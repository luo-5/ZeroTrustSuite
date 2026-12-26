package net.zerotrust.notes

import net.zerotrust.sync.LegacyEnvelopeDecoder
import net.zerotrust.sync.SyncNamespace
import net.zerotrust.sync.ZeroTrustEnvelopeV3
import org.json.JSONArray
import org.json.JSONObject
import java.util.Arrays

/**
 * 历史 V1 同步数据包结构（保留以 100% 兼容 GoldenNotesCompatibilityTest 及 V1 离线导入）
 */
data class SyncPacket(
    val version: Int = 1,
    val deviceId: String,
    val timestamp: Long = System.currentTimeMillis(),
    val payloadBase64: String,
    val checksumSha256: String
) {
    fun toJson(): JSONObject {
        return JSONObject().apply {
            put("version", version)
            put("deviceId", deviceId)
            put("timestamp", timestamp)
            put("payload", payloadBase64)
            put("checksum", checksumSha256)
        }
    }
}

/**
 * 零知识端到端加密同步与备份管理器 (v3.0)
 * 1. 所有新导出（云同步包、.ztbak 整库备份、.ztnote 单篇加密备份）统一采用 `ZeroTrustEnvelopeV3`
 *    (`SyncNamespace.SECURE_NOTES`，AEAD V2 0x02 + 完整外层元数据 AAD 绑定)。
 * 2. 解密统一委托至 `LegacyEnvelopeDecoder`，100% 向下兼容 V1 `SyncPacket` / PEM 装甲备份与 V3 信封。
 */
object SyncManager {

    data class UnpackedVaultData(
        val notes: List<SecureNote>,
        val deletedIds: Set<String>,
        val expiredIds: Set<String> = emptySet(),
        val elapsedTimers: Map<String, ElapsedTimer> = emptyMap()
    )

    fun serializeInnerVaultPayload(
        notes: List<SecureNote>,
        deletedIds: Set<String> = emptySet(),
        expiredIds: Set<String> = emptySet()
    ): ByteArray = NotesVaultEncoding.encode(notes, deletedIds, expiredIds = expiredIds)

    fun parseInnerVaultPayload(
        plainBytes: ByteArray,
        nowMs: Long = System.currentTimeMillis()
    ): UnpackedVaultData {
        val text = String(plainBytes, Charsets.UTF_8).trim()
        if (text.isEmpty()) return UnpackedVaultData(emptyList(), emptySet())

        val notesArray: JSONArray
        val deletedSet = LinkedHashSet<String>()
        val expired = LinkedHashSet<String>()
        val elapsed = linkedMapOf<String, ElapsedTimer>()
        if (text.startsWith("{")) {
            val rootObj = JSONObject(text)
            notesArray = rootObj.optJSONArray("notes") ?: JSONArray()
            val delArr = rootObj.optJSONArray("deleted_ids")
            if (delArr != null) {
                for (i in 0 until delArr.length()) {
                    val id = delArr.optString(i)
                    if (id.isNotBlank()) deletedSet.add(id)
                }
            }
            rootObj.optJSONArray("expired_ids")?.let { reasons ->
                for (i in 0 until reasons.length()) {
                    val id = reasons.optString(i)
                    if (id in deletedSet) expired.add(id)
                }
            }
        } else {
            notesArray = JSONArray(text)
        }

        val list = ArrayList<SecureNote>(notesArray.length())
        for (i in 0 until notesArray.length()) {
            val note = SecureNote.fromJson(notesArray.getJSONObject(i))
            if (note.isExpired(nowMs)) {
                if (note.id !in deletedSet) elapsed[note.id] = ElapsedTimer(note.updatedAt, note.expiresAt)
                expired.add(note.id)
                deletedSet.add(note.id)
            } else if (!note.isEffectivelyBlank() && note.id !in deletedSet) {
                list.add(note)
            }
        }
        return UnpackedVaultData(list.filterNot { it.id in expired }, deletedSet, expired, elapsed)
    }

    fun sealEnvelopeV3(
        deviceId: String,
        notes: List<SecureNote>,
        syncKeyChars: CharArray,
        deletedIds: Set<String> = emptySet(),
        seq: Long = 1L,
        prevHash: String = ZeroTrustEnvelopeV3.GENESIS_PREV_HASH,
        timestamp: Long = System.currentTimeMillis(),
        kdfParams: ZeroTrustEnvelopeV3.KdfParams = ZeroTrustEnvelopeV3.KdfParams(),
        expiredIds: Set<String> = emptySet()
    ): String {
        val plainBytes = serializeInnerVaultPayload(notes, deletedIds, expiredIds)
        return try {
            ZeroTrustEnvelopeV3.seal(
                plainBytes = plainBytes,
                syncKeyChars = syncKeyChars,
                namespace = SyncNamespace.SECURE_NOTES,
                seq = seq,
                prevHash = prevHash,
                timestamp = timestamp,
                deviceId = deviceId,
                kdfParams = kdfParams
            )
        } finally {
            Arrays.fill(plainBytes, 0.toByte())
        }
    }

    fun exportArmoredBackup(
        deviceId: String,
        notes: List<SecureNote>,
        syncKeyChars: CharArray,
        deletedIds: Set<String> = emptySet(),
        kdfParams: ZeroTrustEnvelopeV3.KdfParams = ZeroTrustEnvelopeV3.KdfParams(),
        expiredIds: Set<String> = emptySet()
    ): String {
        val plainBytes = serializeInnerVaultPayload(notes, deletedIds, expiredIds)
        return try {
            ZeroTrustEnvelopeV3.sealArmored(
                plainBytes = plainBytes,
                syncKeyChars = syncKeyChars,
                namespace = SyncNamespace.SECURE_NOTES,
                deviceId = deviceId,
                kdfParams = kdfParams
            )
        } finally {
            Arrays.fill(plainBytes, 0.toByte())
        }
    }

    fun exportArmoredBackup(
        deviceId: String,
        notes: List<SecureNote>,
        syncKey: String,
        deletedIds: Set<String> = emptySet()
    ): String {
        val keyChars = syncKey.toCharArray()
        return try {
            exportArmoredBackup(deviceId, notes, keyChars, deletedIds)
        } finally {
            Arrays.fill(keyChars, '\u0000')
        }
    }

    fun exportSingleNoteEncrypted(
        note: SecureNote,
        passphraseChars: CharArray,
        deviceId: String = "ZeroTrustNotes-Single",
        kdfParams: ZeroTrustEnvelopeV3.KdfParams = ZeroTrustEnvelopeV3.KdfParams()
    ): String {
        require(!note.isExpired()) { "这篇记事已到期" }
        return exportArmoredBackup(
            deviceId = deviceId,
            notes = listOf(note),
            syncKeyChars = passphraseChars,
            deletedIds = emptySet(),
            kdfParams = kdfParams
        )
    }

    fun importArmoredBackupWithMetadata(
        armoredText: String,
        syncKeyChars: CharArray
    ): UnpackedVaultData {
        LegacyEnvelopeDecoder.decode(
            rawJsonOrArmored = armoredText,
            syncKeyChars = syncKeyChars,
            expectedNamespace = SyncNamespace.SECURE_NOTES
        ).use { decoded ->
            return parseInnerVaultPayload(decoded.plainJsonBytes)
        }
    }

    fun importArmoredBackupWithMetadata(
        armoredText: String,
        syncKey: String
    ): UnpackedVaultData {
        val keyChars = syncKey.toCharArray()
        return try {
            importArmoredBackupWithMetadata(armoredText, keyChars)
        } finally {
            Arrays.fill(keyChars, '\u0000')
        }
    }

    fun importArmoredBackup(
        armoredText: String,
        syncKeyChars: CharArray
    ): List<SecureNote> = importArmoredBackupWithMetadata(armoredText, syncKeyChars).notes

    fun importArmoredBackup(
        armoredText: String,
        syncKey: String
    ): List<SecureNote> = importArmoredBackupWithMetadata(armoredText, syncKey).notes

    fun unpackSyncPacketWithMetadata(
        packet: SyncPacket,
        masterPasswordChars: CharArray
    ): UnpackedVaultData = importArmoredBackupWithMetadata(packet.toJson().toString(), masterPasswordChars)

    fun unpackSyncPacket(
        packet: SyncPacket,
        masterPasswordChars: CharArray
    ): List<SecureNote> = unpackSyncPacketWithMetadata(packet, masterPasswordChars).notes

    fun mergeNotes(
        localNotes: List<SecureNote>,
        remoteNotes: List<SecureNote>,
        deletedIds: Set<String> = emptySet()
    ): List<SecureNote> {
        val noteMap = LinkedHashMap<String, SecureNote>()
        val now = System.currentTimeMillis()
        val removed = deletedIds + NoteExpiry.dueIds(localNotes, now) + NoteExpiry.dueIds(remoteNotes, now)
        localNotes.filter { !it.isEffectivelyBlank() && it.id !in removed }
            .forEach { noteMap[it.id] = it }

        remoteNotes.filter { !it.isEffectivelyBlank() && it.id !in removed }
            .forEach { remote ->
                val existing = noteMap[remote.id]
                if (existing == null || remote.updatedAt > existing.updatedAt) {
                    noteMap[remote.id] = remote
                }
            }

        return noteMap.values.sortedWith(
            compareByDescending<SecureNote> { it.isPinned }
                .thenByDescending { it.updatedAt }
        )
    }
}
