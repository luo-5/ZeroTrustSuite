package net.zerotrust.notes

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import net.zerotrust.crypto.AeadCipher
import net.zerotrust.crypto.Argon2Kdf
import net.zerotrust.crypto.CharUtils
import net.zerotrust.crypto.KeystoreBlobStore
import net.zerotrust.crypto.PreOpSnapshotStore
import net.zerotrust.crypto.SecureBytes
import net.zerotrust.crypto.VaultCorruptException
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileNotFoundException
import java.security.SecureRandom
import java.util.Arrays
import java.util.Base64

internal class NotesVaultDiskStore(
    private val vaultFile: File,
    private val hardwareDekFile: File,
    private val metaFile: File,
    private val bioTokenFile: File,
    private val preOpSnapshotFile: File,
    private val cipherBackend: NotesVaultRepository.VaultCipherBackend,
    private val preferences: NotesPreferences,
    private val preOpSnapshotStore: PreOpSnapshotStore? = null,
    initiallyLocked: Boolean
) {
    val ioMutex = Mutex()
    val cacheLock = Any()

    @Volatile var cachedNotes: List<SecureNote>? = null
    @Volatile var isVaultLocked: Boolean = initiallyLocked
    @Volatile var sessionDek: SecureBytes? = null
    @Volatile var sessionStrongDek: SecureBytes? = null
    @Volatile var pendingStrongDek: ByteArray? = null
    @Volatile var lastCorruptError: String? = null
    @Volatile var lastDiskWriteError: String? = null

    private val _vaultErrorFlow = MutableStateFlow<String?>(null)
    val vaultErrorFlow: StateFlow<String?> = _vaultErrorFlow.asStateFlow()

    fun publishVaultError() { _vaultErrorFlow.value = lastCorruptError ?: lastDiskWriteError }

    fun hasPreOpSnapshot(): Boolean =
        preOpSnapshotStore?.hasSnapshot() ?: (preOpSnapshotFile.exists() && preOpSnapshotFile.length() > 0L)

    fun getPreOpSnapshotTimestamp(): Long? =
        preOpSnapshotStore?.getSnapshotTimestamp()
            ?: if (hasPreOpSnapshot()) preOpSnapshotFile.lastModified() else null

    fun evictMemoryCache() {
        synchronized(cacheLock) {
            cachedNotes = null
            isVaultLocked = true
            sessionDek?.close()
            sessionDek = null
            sessionStrongDek?.close()
            sessionStrongDek = null
            pendingStrongDek?.let { Arrays.fill(it, 0.toByte()) }
            pendingStrongDek = null
        }
    }

    fun commitListLocked(list: List<SecureNote>, deleted: Set<String>): List<SecureNote> {
        val clean = list.toList()
        if (!persistVaultInternal(clean, deleted = deleted)) return synchronized(cacheLock) { cachedNotes.orEmpty() }
        synchronized(cacheLock) {
            if (isVaultLocked) return emptyList()
            cachedNotes = clean
            lastCorruptError = null
            publishVaultError()
        }
        return clean
    }

    fun loadFromDiskInternal(): List<SecureNote> {
        if (!vaultFile.exists()) {
            return try {
                if (!preferences.isStrongBiometricEnabled()) {
                    getOrCreateHardwareDek()
                }
                synchronized(cacheLock) {
                    if (isVaultLocked) return emptyList()
                    lastCorruptError = null
                    cachedNotes = emptyList()
                    publishVaultError()
                }
                emptyList()
            } catch (e: Exception) {
                synchronized(cacheLock) {
                    if (KeystoreBlobStore.isKeyAccessFailure(e)) {
                        cachedNotes = null
                        isVaultLocked = true
                        lastCorruptError = null
                        lastDiskWriteError = e.message ?: "设备或硬件密钥已锁定，请重新认证"
                    } else {
                        lastCorruptError = e.message
                    }
                    publishVaultError()
                }
                emptyList()
            }
        }

        var decryptedBytes: ByteArray? = null
        return try {
            val raw = vaultFile.readBytes()
            val (bytes, migrated) = decryptVaultBytes(raw)
            decryptedBytes = bytes
            val parsed = parseNotesJsonArray(bytes)
            val afterDemoClean = cleanLegacyDemos(parsed)
            val trashPurge = NotesVaultRepository.purgeExpiredTrashedNotes(afterDemoClean)
            if (trashPurge.purgedIds.isNotEmpty()) {
                preferences.mergeDeletedNoteIds(trashPurge.purgedIds)
            }
            val cleaned = trashPurge.keptNotes.toList()
            synchronized(cacheLock) {
                if (isVaultLocked) return emptyList()
                lastCorruptError = null
                cachedNotes = cleaned
                publishVaultError()
            }
            if (migrated || afterDemoClean.size != parsed.size || trashPurge.purgedIds.isNotEmpty()) {
                persistVaultInternal(cleaned)
            }
            cleaned
        } catch (e: VaultCorruptException) {
            synchronized(cacheLock) { lastCorruptError = e.message; publishVaultError() }
            emptyList()
        } catch (e: SecurityException) {
            synchronized(cacheLock) {
                cachedNotes = null
                isVaultLocked = true
                lastCorruptError = null
                lastDiskWriteError = e.message ?: "设备或硬件密钥已锁定，请重新认证"
                publishVaultError()
            }
            emptyList()
        } catch (e: Exception) {
            if (KeystoreBlobStore.isKeyAccessFailure(e)) {
                synchronized(cacheLock) {
                    cachedNotes = null
                    isVaultLocked = true
                    lastCorruptError = null
                    lastDiskWriteError = e.message ?: "设备或硬件密钥已锁定，请重新认证"
                    publishVaultError()
                }
                return emptyList()
            }
            KeystoreBlobStore.isolateCorruptFile(vaultFile)
            synchronized(cacheLock) {
                lastCorruptError = "读取本地笔记金库异常 (${e.message ?: e.javaClass.simpleName})"
                publishVaultError()
            }
            emptyList()
        } finally {
            decryptedBytes?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    private fun cleanLegacyDemos(notes: List<SecureNote>): List<SecureNote> {
        val demos = notes.filter { LegacyDemoCleaner.isBuiltInDemoNote(it) }
        if (demos.isEmpty()) return notes
        preferences.mergeDeletedNoteIds(demos.map { it.id })
        return notes.filterNot { LegacyDemoCleaner.isBuiltInDemoNote(it) }
    }

    private fun decryptVaultBytes(raw: ByteArray): Pair<ByteArray, Boolean> {
        if (isStrongFrame(raw)) {
            val dek = synchronized(cacheLock) { sessionStrongDek }
                ?: throw SecurityException("强生物识别会话尚未解锁，禁止解密本地笔记金库")
            val payload = raw.copyOfRange(STRONG_FRAME_MAGIC.size, raw.size)
            return try {
                AeadCipher.decrypt(payload, dek, NotesVaultRepository.STRONG_VAULT_AAD) to false
            } catch (e: Exception) {
                if (isVaultLocked || dek.isDestroyed) throw SecurityException("金库已锁定", e)
                val backup = KeystoreBlobStore.isolateCorruptFile(vaultFile)
                throw VaultCorruptException("强生物识别内层笔记密文校验未通过", backupFile = backup, cause = e)
            }
        }

        val dek = getOrCreateHardwareDek()
        val (innerCipherBytes, outerMigrated) =
            cipherBackend.readVaultMigrating(vaultFile, NotesVaultRepository.VAULT_PURPOSE_AAD)
        val isInnerV2 = innerCipherBytes.isNotEmpty() && innerCipherBytes[0] == AeadCipher.CIPHER_VERSION_V2
        val innerAad = if (isInnerV2) NotesVaultRepository.VAULT_PURPOSE_AAD else null
        val plainBytes = try {
            AeadCipher.decrypt(innerCipherBytes, dek, innerAad)
        } catch (e: Exception) {
            if (isVaultLocked || dek.isDestroyed) throw SecurityException("金库已锁定", e)
            val backup = KeystoreBlobStore.isolateCorruptFile(vaultFile)
            throw VaultCorruptException("内层笔记密文校验未通过", backupFile = backup, cause = e)
        }
        return plainBytes to (outerMigrated || !isInnerV2)
    }

    private fun installSessionDek(dek: SecureBytes): SecureBytes = synchronized(cacheLock) {
        if (isVaultLocked) {
            dek.close()
            throw SecurityException("金库已锁定")
        }
        sessionDek = dek
        dek
    }

    private fun getOrCreateHardwareDek(): SecureBytes {
        synchronized(cacheLock) { sessionDek?.let { if (!it.isDestroyed) return it } }

        if (hardwareDekFile.exists()) {
            val (dekBytes, dekMigrated) = cipherBackend.readVaultMigrating(
                hardwareDekFile,
                NotesVaultRepository.VAULT_PURPOSE_AAD
            )
            if (dekMigrated) {
                cipherBackend.writeVaultV2(hardwareDekFile, dekBytes, NotesVaultRepository.VAULT_PURPOSE_AAD)
            }
            val dek = SecureBytes(dekBytes)
            installSessionDek(dek)
            return dek
        }

        if (bioTokenFile.exists() && metaFile.exists()) {
            var passBytes: ByteArray? = null
            var passChars: CharArray? = null
            try {
                val (rawPassBytes, bioMigrated) = cipherBackend.readBioTokenMigrating(
                    bioTokenFile,
                    NotesVaultRepository.BIO_TOKEN_PURPOSE_AAD
                )
                passBytes = rawPassBytes
                if (bioMigrated) {
                    cipherBackend.writeBioTokenV2(bioTokenFile, rawPassBytes, NotesVaultRepository.BIO_TOKEN_PURPOSE_AAD)
                }
                passChars = CharUtils.utf8BytesToChars(rawPassBytes)
                val salt = readMetaSalt()
                val migratedDek = Argon2Kdf.deriveKey(passChars, salt)
                val dekCopy = migratedDek.copyData()
                try {
                    cipherBackend.writeVaultV2(hardwareDekFile, dekCopy, NotesVaultRepository.VAULT_PURPOSE_AAD)
                } finally {
                    Arrays.fill(dekCopy, 0.toByte())
                }
                installSessionDek(migratedDek)
                return migratedDek
            } catch (e: Exception) {
                if (KeystoreBlobStore.isKeyAccessFailure(e)) throw SecurityException(e.message, e)
                if (vaultFile.exists()) {
                    KeystoreBlobStore.isolateCorruptFile(vaultFile)
                    throw VaultCorruptException("历史生物识别密钥迁移失败，已保护性锁定原金库文件", cause = e)
                }
            } finally {
                passBytes?.let { Arrays.fill(it, 0.toByte()) }
                passChars?.let { Arrays.fill(it, '\u0000') }
            }
        }

        if (vaultFile.exists()) {
            KeystoreBlobStore.isolateCorruptFile(vaultFile)
            throw VaultCorruptException("检测到现有加密笔记金库缺少匹配硬件密钥，已保护性锁定原文件以防覆盖")
        }

        val randomBytes = ByteArray(32).also { SecureRandom().nextBytes(it) }
        return try {
            cipherBackend.writeVaultV2(hardwareDekFile, randomBytes, NotesVaultRepository.VAULT_PURPOSE_AAD)
            val dek = SecureBytes(randomBytes.copyOf())
            installSessionDek(dek)
            dek
        } finally {
            Arrays.fill(randomBytes, 0.toByte())
        }
    }

    private fun readMetaSalt(): ByteArray {
        val metaJson = JSONObject(metaFile.readText(Charsets.UTF_8))
        return Base64.getMimeDecoder().decode(metaJson.getString("salt").trim())
    }

    fun persistVaultInternal(
        notes: List<SecureNote>,
        strong: Boolean = preferences.isStrongBiometricEnabled(),
        recovering: Boolean = false,
        deleted: Set<String> = preferences.getDeletedNoteIds()
    ): Boolean {
        if (isVaultLocked) return false
        if (!recovering && lastCorruptError != null && notes.isEmpty()) return false
        var plainBytes: ByteArray? = null
        try {
            plainBytes = NotesVaultEncoding.encode(notes, deleted, local = true)
            val strongDek = synchronized(cacheLock) { sessionStrongDek }
            if (strong) {
                if (strongDek == null || strongDek.isDestroyed) throw SecurityException("强认证会话已结束")
                val enc = AeadCipher.encryptV2(plainBytes, strongDek, NotesVaultRepository.STRONG_VAULT_AAD)
                KeystoreBlobStore.writeAtomicRawBytes(vaultFile, wrapStrongFrame(enc))
            } else {
                val dek = getOrCreateHardwareDek()
                val innerCipherBytes = AeadCipher.encryptV2(plainBytes, dek, NotesVaultRepository.VAULT_PURPOSE_AAD)
                cipherBackend.writeVaultV2(vaultFile, innerCipherBytes, NotesVaultRepository.VAULT_PURPOSE_AAD)
            }
            lastDiskWriteError = null
            publishVaultError()
            return true
        } catch (e: Exception) {
            lastDiskWriteError = if (e.message == NotesVaultEncoding.LIMIT_MESSAGE) e.message else "笔记金库磁盘写入失败 (${e.message ?: e.javaClass.simpleName})"
            publishVaultError()
            return false
        } finally {
            plainBytes?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    fun savePreOpSnapshotLocked(): Result<Unit> {
        var plainBytes: ByteArray? = null
        return try {
            val current = synchronized(cacheLock) { cachedNotes } ?: loadFromDiskInternal()
            plainBytes = NotesVaultEncoding.encode(current, preferences.getDeletedNoteIds(), forUndo = true)
            if (preOpSnapshotStore != null) {
                preOpSnapshotStore.saveSnapshot(plainBytes)
            } else {
                cipherBackend.writeVaultV2(preOpSnapshotFile, plainBytes, NotesVaultRepository.PRE_OP_SNAPSHOT_AAD)
                Result.success(Unit)
            }
        } catch (e: Exception) {
            Result.failure(e)
        } finally {
            plainBytes?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    suspend fun restorePreOpSnapshot(): Result<Int> = withContext(Dispatchers.IO) {
        ioMutex.withLock {
            if (isVaultLocked) return@withLock Result.failure(SecurityException("金库已锁定"))
            if (!hasPreOpSnapshot()) {
                return@withLock Result.failure(FileNotFoundException("未找到可用的操作前加密快照"))
            }
            var plainBytes: ByteArray? = null
            try {
                val bytes = if (preOpSnapshotStore != null) {
                    preOpSnapshotStore.restoreSnapshot().getOrThrow()
                } else {
                    cipherBackend.readVaultMigrating(preOpSnapshotFile, NotesVaultRepository.PRE_OP_SNAPSHOT_AAD).first
                }
                plainBytes = bytes
                val unpacked = SyncManager.parseInnerVaultPayload(bytes)
                check(persistVaultInternal(unpacked.notes, recovering = true, deleted = unpacked.deletedIds)) { "快照还原未写入磁盘" }
                preferences.savePreSyncDeletedIdsSnapshot(unpacked.deletedIds)
                preferences.restorePreSyncDeletedIdsSnapshot()
                synchronized(cacheLock) {
                    if (isVaultLocked) throw SecurityException("金库已锁定")
                    cachedNotes = unpacked.notes
                    lastCorruptError = null
                    publishVaultError()
                }
                Result.success(unpacked.notes.size)
            } catch (e: Exception) {
                Result.failure(e)
            } finally {
                plainBytes?.let { Arrays.fill(it, 0.toByte()) }
            }
        }
    }

    suspend fun clearVaultErrorAndReset() = withContext(Dispatchers.IO) {
        ioMutex.withLock {
            preferences.setStrongBiometricEnabled(false, null)
            synchronized(cacheLock) {
                sessionStrongDek?.close()
                sessionStrongDek = null
                pendingStrongDek?.let { Arrays.fill(it, 0.toByte()) }
                pendingStrongDek = null
                if (lastCorruptError != null) {
                    KeystoreBlobStore.isolateCorruptFile(vaultFile)
                    KeystoreBlobStore.isolateCorruptFile(hardwareDekFile)
                    vaultFile.delete()
                    hardwareDekFile.delete()
                    sessionDek?.close()
                    sessionDek = null
                    cachedNotes = emptyList()
                }
                lastCorruptError = null
                lastDiskWriteError = null
                publishVaultError()
            }
        }
    }

    private fun parseNotesJsonArray(bytes: ByteArray): List<SecureNote> {
        val jsonArray = JSONArray(String(bytes, Charsets.UTF_8))
        return List(jsonArray.length()) { idx -> SecureNote.fromJson(jsonArray.getJSONObject(idx)) }
    }

    companion object {
        private val STRONG_FRAME_MAGIC = byteArrayOf('Z'.code.toByte(), 'T'.code.toByte(), 'S'.code.toByte(), 0x02)

        fun isStrongFrame(raw: ByteArray): Boolean =
            raw.size >= STRONG_FRAME_MAGIC.size &&
                raw[0] == STRONG_FRAME_MAGIC[0] &&
                raw[1] == STRONG_FRAME_MAGIC[1] &&
                raw[2] == STRONG_FRAME_MAGIC[2] &&
                raw[3] == STRONG_FRAME_MAGIC[3]

        fun wrapStrongFrame(encryptedAeadV2: ByteArray): ByteArray {
            val frame = ByteArray(STRONG_FRAME_MAGIC.size + encryptedAeadV2.size)
            System.arraycopy(STRONG_FRAME_MAGIC, 0, frame, 0, STRONG_FRAME_MAGIC.size)
            System.arraycopy(encryptedAeadV2, 0, frame, STRONG_FRAME_MAGIC.size, encryptedAeadV2.size)
            return frame
        }
    }
}
