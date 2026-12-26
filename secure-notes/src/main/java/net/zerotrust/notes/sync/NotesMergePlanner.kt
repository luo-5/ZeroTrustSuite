package net.zerotrust.notes.sync

import net.zerotrust.notes.ElapsedTimer
import net.zerotrust.notes.isExpired
import net.zerotrust.notes.NoteExpiry
import net.zerotrust.notes.SecureNote
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID

/**
 * 纯 Kotlin 实现的多版本笔记两阶段冲突安全合并规划器（Zero Data-Loss Notes Merge Planner）。
 * 特性：
 * 1. 严格 0% 数据丢失：双端并发修改导致内容冲突时，绝不静默覆盖，完整保留本地修改并自动分叉云端版本为独立副本；
 * 2. 深度等价性判定：递归比对标题、正文、检查清单每一项（文本+勾选状态）、颜色、标签、归档与私密锁状态；
 * 3. 跨版本多快照聚合：支持在历史回滚时自动将多快照按时间倒序合并；
 * 4. 纯 Kotlin 逻辑，无 Android 依赖，支持快速单测。
 */
object NotesMergePlanner {

    data class VersionNotesSnapshot(
        val versionId: String,
        val versionTimestamp: Long,
        val notes: List<SecureNote>
    )

    data class LocalMergePlanResult(
        val mergedNotes: List<SecureNote>,
        val addedFromCloudCount: Int,
        val updatedFromCloudCount: Int,
        val unchangedCount: Int,
        val conflictedCount: Int,
        val forkedNotes: List<SecureNote>,
        val expiredIds: Set<String> = emptySet()
    )

    /**
     * 计算单篇笔记的规范化内容 SHA-256 摘要，与 isContentEquivalent 字段规则完全对齐，
     * 用作三方合并基线指纹（识别单端未修改场景，避免无谓冲突副本）。
     */
    fun computeContentHash(note: SecureNote): String {
        val md = MessageDigest.getInstance("SHA-256")
        fun updateStr(s: String) {
            val bytes = s.toByteArray(Charsets.UTF_8)
            md.update(ByteBuffer.allocate(4).putInt(bytes.size).array())
            try {
                md.update(bytes)
            } finally {
                bytes.fill(0)
            }
        }
        fun updateBool(b: Boolean) {
            md.update(if (b) 1.toByte() else 0.toByte())
        }
        fun updateInt(v: Int) {
            md.update(ByteBuffer.allocate(4).putInt(v).array())
        }

        updateStr(note.title.trim())
        updateStr(note.content.trim())
        updateBool(note.isChecklist)
        if (note.isChecklist) {
            updateInt(note.checklistItems.size)
            for (item in note.checklistItems) {
                updateStr(item.text.trim())
                updateBool(item.isChecked)
            }
        }
        val sortedTags = note.tags.sorted()
        updateInt(sortedTags.size)
        for (tag in sortedTags) {
            updateStr(tag)
        }
        updateStr(note.colorKey)
        updateStr(note.category.trim())
        updateBool(note.isPinned)
        updateBool(note.isFavorite)
        updateBool(note.isArchived)
        updateBool(note.isTrashed)
        updateBool(note.isLocked)

        // Leave the exact historical digest untouched for notes without attachments.
        if (note.attachments.isNotEmpty()) {
            updateStr("attachments")
            updateInt(note.attachments.size)
            for (image in note.attachments) updateStr(image.sha256)
        }
        if (note.expiresAt > 0) {
            updateStr("expiresAt")
            updateStr(note.expiresAt.toString())
        }
        return net.zerotrust.crypto.SecureBytes.use(md.digest()) { bytes ->
            bytes.joinToString("") { "%02x".format(it) }
        }
    }

    /**
     * 判断两篇笔记在内容、待办清单、标签与状态等属性上是否深度等价
     */
    fun isContentEquivalent(a: SecureNote, b: SecureNote): Boolean {
        if (a.expiresAt != b.expiresAt) return false
        if (a.title.trim() != b.title.trim()) return false
        if (a.content.trim() != b.content.trim()) return false
        if (a.isChecklist != b.isChecklist) return false
        if (a.isChecklist) {
            if (a.checklistItems.size != b.checklistItems.size) return false
            for (i in a.checklistItems.indices) {
                val itemA = a.checklistItems[i]
                val itemB = b.checklistItems[i]
                if (itemA.text.trim() != itemB.text.trim() || itemA.isChecked != itemB.isChecked) {
                    return false
                }
            }
        }
        if (a.tags.sorted() != b.tags.sorted()) return false
        if (a.colorKey != b.colorKey) return false
        if (a.category.trim() != b.category.trim()) return false
        if (a.isPinned != b.isPinned) return false
        if (a.isFavorite != b.isFavorite) return false
        if (a.isArchived != b.isArchived) return false
        if (a.isTrashed != b.isTrashed) return false
        if (a.isLocked != b.isLocked) return false
        if (a.attachments.map { it.sha256 } != b.attachments.map { it.sha256 }) return false
        return true
    }

    /**
     * 将多个历史快照聚合为一个最新远端笔记集合（按快照时间倒序，最新出现的为准）
     */
    fun consolidateVersionSnapshots(snapshots: List<VersionNotesSnapshot>): List<SecureNote> {
        if (snapshots.isEmpty()) return emptyList()
        if (snapshots.size == 1) return snapshots[0].notes

        val sortedSnapshots = snapshots.sortedByDescending { it.versionTimestamp }
        val noteMap = LinkedHashMap<String, SecureNote>()

        for (snapshot in sortedSnapshots) {
            for (note in snapshot.notes) {
                if (!note.isEffectivelyBlank() && !noteMap.containsKey(note.id)) {
                    noteMap[note.id] = note
                }
            }
        }
        return noteMap.values.toList()
    }

    /**
     * 执行冲突安全合并决策：
     * 1. 过滤任何一端已在墓碑列表 (deletedIds) 中的笔记；
     * 2. 云端新增且本地无对应 ID：安全合并入库 (addedFromCloudCount)；
     * 3. 双端均有且内容深度等价：取修改时间较大者，安全去重 (unchangedCount)；
     * 4. 双端均有且内容产生冲突：
     *    - 严守 0% 数据丢失原则；
     *    - 保留本地修改原汁原味；
     *    - 将云端版本自动分叉保存为新笔记「原标题 (云端副本 YYYY-MM-DD HH:mm)」，附带「冲突副本」标签与全新 UUID；
     * 5. 本地独有笔记：完好保留；
     * 6. 最终按置顶状态与修改时间倒序返回。
     */
    fun planMerge(
        localNotes: List<SecureNote>,
        remoteNotes: List<SecureNote>,
        deletedIds: Set<String> = emptySet(),
        currentTimeMs: Long = System.currentTimeMillis(),
        baselineHashes: Map<String, String> = emptyMap(),
        preserveDeletedEdits: Boolean = true,
        expiredIds: Set<String> = emptySet()
    ): LocalMergePlanResult {
        val elapsed = remoteNotes.asSequence().filter { it.isExpired(currentTimeMs) }
            .associate { it.id to ElapsedTimer(it.updatedAt, it.expiresAt) }
        val expired = expiredIds + NoteExpiry.dueIds(localNotes, currentTimeMs) +
            (elapsed.keys - NoteExpiry.superseded(elapsed, localNotes))
        val removed = deletedIds + expired
        val validLocal = localNotes.filter { !it.isEffectivelyBlank() && it.id !in removed }
        val validRemote = remoteNotes.filter { !it.isExpired(currentTimeMs) && !it.isEffectivelyBlank() && it.id !in removed }

        val localMap = validLocal.associateBy { it.id }
        val remoteMap = validRemote.associateBy { it.id }

        val mergedMap = LinkedHashMap<String, SecureNote>()
        val forkedList = mutableListOf<SecureNote>()

        var addedCount = 0
        var updatedCount = 0
        var unchangedCount = 0
        var conflictedCount = 0

        val dateFormat = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault())

        // 1. 处理所有远端笔记
        for (remote in validRemote) {
            val local = localMap[remote.id]
            if (local == null) {
                // 本地不存在该笔记 -> 云端新增
                mergedMap[remote.id] = remote
                addedCount++
            } else if (isContentEquivalent(local, remote)) {
                // 内容深度等价 -> 幂等安全合并，取较新时间戳
                val finalNote = if (remote.updatedAt > local.updatedAt) remote else local
                mergedMap[remote.id] = finalNote
                unchangedCount++
            } else {
                val baseHash = baselineHashes[remote.id]
                val localHash = if (baseHash != null) computeContentHash(local) else null
                val remoteHash = if (baseHash != null) computeContentHash(remote) else null

                if (baseHash != null && localHash == baseHash && remoteHash != baseHash) {
                    // 三方合并判定：仅云端修改、本地未相对基线变更 -> 直接快进采用云端新版，无冲突
                    mergedMap[remote.id] = remote
                    updatedCount++
                } else if (baseHash != null && remoteHash == baseHash && localHash != baseHash) {
                    // 三方合并判定：仅本地修改、云端仍与基线一致 -> 直接保留本地修改，无冲突
                    mergedMap[local.id] = local
                    unchangedCount++
                } else if (local.expiresAt != remote.expiresAt &&
                    isContentEquivalent(local.copy(expiresAt = remote.expiresAt), remote)) {
                    // Changing just the deadline must never fork an untimed copy of the same secret.
                    val winner = when {
                        local.updatedAt != remote.updatedAt -> if (local.updatedAt > remote.updatedAt) local else remote
                        local.expiresAt == 0L -> remote
                        remote.expiresAt == 0L -> local
                        local.expiresAt < remote.expiresAt -> local
                        else -> remote
                    }
                    mergedMap[local.id] = winner
                    if (winner === remote) updatedCount++ else unchangedCount++
                } else {
                    // 真正双端并发修改冲突（或无基线可追溯）：严守 0% 数据丢失原则
                    // 保留本地修改，同时将云端版本分叉为带时间戳的副本
                    val timeStr = dateFormat.format(Date(remote.updatedAt.coerceAtLeast(1000L)))
                    val baseTitle = remote.title.ifBlank { "无标题记事" }
                    val forkedTitle = "$baseTitle (云端副本 $timeStr)"
                    val updatedTags = if ("冲突副本" in remote.tags) remote.tags else remote.tags + "冲突副本"

                    val forkedNote = remote.copy(
                        id = UUID.randomUUID().toString(),
                        title = forkedTitle,
                        tags = updatedTags,
                        createdAt = remote.createdAt,
                        updatedAt = currentTimeMs
                    )

                    mergedMap[local.id] = local
                    mergedMap[forkedNote.id] = forkedNote
                    forkedList.add(forkedNote)
                    conflictedCount++
                }
            }
        }

        // 2. 处理本地独有笔记（远端无此 ID）
        for (local in validLocal) {
            if (!remoteMap.containsKey(local.id)) {
                mergedMap[local.id] = local
            }
        }

        // 墓碑没有可比较的修改时间。删除原 ID，只有相对共同基线发生修改的内容才保留为副本。
        // 派生出的 ID 在两端和重试时一致，显式跳过的历史记录不参与恢复。
        if (preserveDeletedEdits && deletedIds.isNotEmpty()) {
            for (note in localNotes + remoteNotes) {
                if (note.isExpired(currentTimeMs) || note.id in expired || note.id !in deletedIds || note.isEffectivelyBlank() || note.isTrashed) continue
                val baseline = baselineHashes[note.id] ?: continue
                val hash = computeContentHash(note)
                if (hash == baseline) continue
                val forkId = UUID.nameUUIDFromBytes("deleted-edit:${note.id}:$hash".toByteArray()).toString()
                if (forkId in removed || forkId in mergedMap) continue
                val copy = note.copy(id = forkId, tags = (note.tags + "冲突副本").distinct())
                mergedMap[forkId] = copy
                forkedList.add(copy)
                conflictedCount++
            }
        }

        // 3. 排序：置顶优先，其次按修改时间倒序
        val sortedList = mergedMap.values.sortedWith(
            compareByDescending<SecureNote> { it.isPinned }
                .thenByDescending { it.updatedAt }
        )

        return LocalMergePlanResult(
            mergedNotes = sortedList,
            addedFromCloudCount = addedCount,
            updatedFromCloudCount = updatedCount,
            unchangedCount = unchangedCount,
            conflictedCount = conflictedCount,
            forkedNotes = forkedList,
            expiredIds = expired
        )
    }
}

