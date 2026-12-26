package net.zerotrust.notes.sync

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import net.zerotrust.crypto.SyncKeyUnavailableException
import net.zerotrust.notes.LegacyDemoCleaner
import net.zerotrust.notes.ElapsedTimer
import net.zerotrust.notes.isExpired
import net.zerotrust.notes.NoteExpiry
import net.zerotrust.notes.NotesBackupKeyManager
import net.zerotrust.notes.NotesVaultRepository
import net.zerotrust.notes.SecureNote
import net.zerotrust.notes.SyncManager
import net.zerotrust.sync.ZeroTrustEnvelopeV3
import java.util.Arrays

/**
 * `.ztbak` 整库备份、`.ztnote` 单篇独立口令导入，以及受 `repo.mutationMutex` 保护的并发合并提交引擎
 */
internal object NotesBackupImportProcessor {

    internal sealed interface MergeCommitStage {
        data class PromptDeletedRecovery(val session: DeletedNotesRecoverySession) : MergeCommitStage
        data class Merged(
            val plan: NotesMergePlanner.LocalMergePlanResult,
            val allDeleted: Set<String>
        ) : MergeCommitStage
    }

    suspend fun tryImportBackupOrNoteText(
        repo: NotesVaultRepository,
        keyManager: NotesBackupKeyManager,
        rawText: String,
        explicitPassphrase: CharArray? = null
    ): NotesImportOutcome = tryImportWithKeyProvider(
        repo = repo,
        rawText = rawText,
        explicitPassphrase = explicitPassphrase,
        deviceSyncKeyProvider = { withContext(Dispatchers.IO) { keyManager.getFixedKeyChars() } }
    )

    internal suspend fun tryImportWithKeyProvider(
        repo: NotesVaultRepository,
        rawText: String,
        explicitPassphrase: CharArray? = null,
        deviceSyncKeyProvider: suspend () -> CharArray
    ): NotesImportOutcome = withContext(Dispatchers.Default) {
        try {
            ZeroTrustEnvelopeV3.extractJsonSubstring(rawText)
        } catch (_: Exception) {
            if (explicitPassphrase != null) Arrays.fill(explicitPassphrase, '\u0000')
            return@withContext NotesImportOutcome.Failure("备份文件格式无效，未找到有效加密信封")
        }

        val keyToTry = try {
            explicitPassphrase?.clone() ?: deviceSyncKeyProvider()
        } catch (e: SyncKeyUnavailableException) {
            return@withContext NotesImportOutcome.Failure(
                e.message ?: "硬件同步密钥当前不可用，请解锁设备后重试"
            )
        }
        val unpacked = try {
            SyncManager.importArmoredBackupWithMetadata(rawText, keyToTry)
        } catch (e: SyncKeyUnavailableException) {
            return@withContext NotesImportOutcome.Failure(
                e.message ?: "硬件同步密钥当前不可用，请解锁设备后重试"
            )
        } catch (e: SecurityException) {
            val isWrongNamespace = e.message?.contains("namespace", ignoreCase = true) == true ||
                e.message?.contains("命名空间") == true
            if (isWrongNamespace) {
                return@withContext NotesImportOutcome.Failure("备份文件不属于安全记事本，已拒绝导入")
            }
            return@withContext if (explicitPassphrase == null) {
                NotesImportOutcome.PassphraseRequired(rawText)
            } else {
                NotesImportOutcome.WrongPassphrase("独立口令错误或文件校验未通过，请重试")
            }
        } catch (e: Exception) {
            return@withContext NotesImportOutcome.Failure("解析失败: ${e.message ?: "不支持的文件格式"}")
        } finally {
            Arrays.fill(keyToTry, '\u0000')
            if (explicitPassphrase != null) Arrays.fill(explicitPassphrase, '\u0000')
        }

        val cleanRemote = unpacked.notes.filterNot { LegacyDemoCleaner.isBuiltInDemoNote(it) }
        val remoteDemos = unpacked.notes.filter { LegacyDemoCleaner.isBuiltInDemoNote(it) }.map { it.id }

        repo.mutationMutex.withLock {
            val latestLocal = repo.loadNotes()
            val superseded = NoteExpiry.superseded(unpacked.elapsedTimers, latestLocal)
            val remoteDeleted = unpacked.deletedIds - superseded
            val expired = repo.getExpiredNoteIds() + (unpacked.expiredIds - superseded)
            if (cleanRemote.size == 1 && cleanRemote.first().id in expired ||
                cleanRemote.isEmpty() && unpacked.expiredIds.isNotEmpty() && unpacked.deletedIds == unpacked.expiredIds) {
                return@withLock NotesImportOutcome.Failure("记事已到期，无法导入")
            }
            if (repo.isLocked() || repo.getLastVaultError() != null || repo.savePreOpSnapshot().isFailure) {
                return@withLock NotesImportOutcome.Failure("无法保存操作前快照，已停止导入")
            }

            val isSingleNoteImport = unpacked.deletedIds.isEmpty() && cleanRemote.size == 1
            val allDeleted = if (isSingleNoteImport) repo.getDeletedNoteIds() - cleanRemote.first().id
                else repo.getDeletedNoteIds() + remoteDeleted + remoteDemos
            val plan = NotesMergePlanner.planMerge(
                localNotes = latestLocal,
                remoteNotes = cleanRemote,
                deletedIds = allDeleted,
                baselineHashes = repo.getSyncBaselineHashes(),
                preserveDeletedEdits = false, expiredIds = expired, currentTimeMs = repo.clock()
            )
            repo.saveNotes(plan.mergedNotes, allDeleted, expiredIds = plan.expiredIds)
            if (repo.isLocked() || repo.getLastVaultError() != null) {
                return@withLock NotesImportOutcome.Failure(repo.getLastVaultError() ?: "导入未写入金库")
            }
            if (isSingleNoteImport) repo.removeDeletedNoteIds(listOf(cleanRemote.first().id))
            else repo.mergeDeletedNoteIds(remoteDeleted + remoteDemos)
            repo.saveSyncBaselineHashes(plan.mergedNotes)

            val msg = when {
                isSingleNoteImport && plan.conflictedCount == 0 ->
                    "已安全解密并导入 1 篇加密记事"
                plan.conflictedCount > 0 ->
                    "已安全合并 ${cleanRemote.size} 条记事，并生成 ${plan.conflictedCount} 篇冲突副本"
                else ->
                    "已成功解密并合并 ${cleanRemote.size} 条记事"
            }
            NotesImportOutcome.Completed(message = msg, notes = repo.loadNotes())
        }
    }

    internal suspend fun commitRemoteMergeLocked(
        repo: NotesVaultRepository,
        cleanRemote: List<SecureNote>,
        effectiveRemoteDeleted: Set<String>,
        sourceLabel: String,
        selectedVersionCount: Int,
        offerDeletedRecovery: Boolean,
        commitSyncMetaImmediately: Boolean,
        expiredIds: Set<String> = emptySet(),
        elapsedTimers: Map<String, ElapsedTimer> = emptyMap()
    ): MergeCommitStage = repo.mutationMutex.withLock {
        val latestLocal = repo.loadNotes()
        check(!repo.isLocked() && repo.getLastVaultError() == null)
        val localDeleted = repo.getDeletedNoteIds()
        val now = repo.clock()
        val timers = elapsedTimers + cleanRemote.filter { it.isExpired(now) }
            .associate { it.id to ElapsedTimer(it.updatedAt, it.expiresAt) }
        val superseded = NoteExpiry.superseded(timers, latestLocal) - (expiredIds - elapsedTimers.keys)
        val remoteDeleted = effectiveRemoteDeleted - superseded
        val expired = repo.getExpiredNoteIds() + ((expiredIds + timers.keys) - superseded)
        if (offerDeletedRecovery) {
            val previouslyDeleted = cleanRemote.filter { it.id in localDeleted && it.id !in expired }
            if (previouslyDeleted.isNotEmpty()) {
                return@withLock MergeCommitStage.PromptDeletedRecovery(
                    DeletedNotesRecoverySession(
                        sourceLabel = sourceLabel,
                        remoteNotes = cleanRemote.filterNot { it.id in expired },
                        remoteDeletedIds = remoteDeleted + expired,
                        expiredIds = expired,
                        deletedCandidates = previouslyDeleted,
                        selectedVersionCount = selectedVersionCount
                    )
                )
            }
        }

        check(!repo.isLocked())
        val allDeleted = localDeleted + remoteDeleted + expired
        val plan = NotesMergePlanner.planMerge(
            localNotes = latestLocal,
            remoteNotes = cleanRemote,
            deletedIds = allDeleted,
            baselineHashes = repo.getSyncBaselineHashes(),
            preserveDeletedEdits = !offerDeletedRecovery,
            expiredIds = expired, currentTimeMs = repo.clock()
        )
        // Leave a live editor's base intact. A manual sync can review a conflicting server
        // change once editing finishes. No editor data enters a background worker.
        if (!commitSyncMetaImmediately) repo.editingNoteId()?.let { id ->
            val original = latestLocal.singleOrNull { it.id == id }
            val merged = plan.mergedNotes.singleOrNull { it.id == id }
            check(id in plan.expiredIds || original == merged || (original != null && merged != null &&
                NotesMergePlanner.isContentEquivalent(original, merged))) { "请完成编辑后再同步" }
        }
        repo.savePreOpSnapshot().getOrThrow()
        repo.saveNotes(plan.mergedNotes, allDeleted, twoWaySync = !commitSyncMetaImmediately, expiredIds = plan.expiredIds)
        check(!repo.isLocked() && repo.getLastVaultError() == null)
        repo.mergeDeletedNoteIds(remoteDeleted)
        if (commitSyncMetaImmediately) {
            repo.saveSyncBaselineHashes(plan.mergedNotes)
            repo.preferences.setLastCloudSyncMs(System.currentTimeMillis())
        }
        MergeCommitStage.Merged(plan.copy(mergedNotes = repo.loadNotes()), repo.getDeletedNoteIds())
    }
}
