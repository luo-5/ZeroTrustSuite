package net.zerotrust.authenticator

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import net.zerotrust.crypto.AeadCipher
import net.zerotrust.crypto.KeystoreBlobStore
import net.zerotrust.crypto.PreOpSnapshotStore
import net.zerotrust.crypto.SecureBytes
import net.zerotrust.crypto.VaultCorruptException
import org.json.JSONArray
import java.io.File
import java.io.FileNotFoundException
import java.util.Arrays

internal class AccountVaultDiskStore(
    private val storageFile: File,
    private val legacyBackupFile: File,
    private val preOpSnapshotFile: File,
    private val cipherBackend: AccountStorage.VaultCipherBackend,
    private val securityPrefs: AuthSecurityPreferences,
    private val preOpSnapshotStore: PreOpSnapshotStore? = null,
    initiallyLocked: Boolean
) {
    val ioMutex = Mutex()
    @Volatile var onMutation: () -> Unit = {}
    val cacheLock = Any()

    @Volatile var cachedAccounts: List<TotpAccount>? = null
    @Volatile var isVaultLocked: Boolean = initiallyLocked
    @Volatile var sessionStrongDek: SecureBytes? = null
    @Volatile var pendingStrongDek: ByteArray? = null
    @Volatile var lastCorruptError: String? = null
    @Volatile var lastDiskWriteError: String? = null
    @Volatile var lastDecryptWasCorrupt: Boolean = false

    private val _vaultErrorFlow = MutableStateFlow<String?>(null)
    val vaultErrorFlow: StateFlow<String?> = _vaultErrorFlow.asStateFlow()

    fun publishVaultError() {
        _vaultErrorFlow.value = lastCorruptError ?: lastDiskWriteError
    }

    fun hasPreOpSnapshot(): Boolean =
        preOpSnapshotStore?.hasSnapshot() ?: (preOpSnapshotFile.exists() && preOpSnapshotFile.length() > 0L)

    fun getPreOpSnapshotTimestamp(): Long? =
        preOpSnapshotStore?.getSnapshotTimestamp()
            ?: if (hasPreOpSnapshot()) preOpSnapshotFile.lastModified() else null

    fun evictMemoryCache() {
        synchronized(cacheLock) {
            cachedAccounts = null
            isVaultLocked = true
            sessionStrongDek?.close()
            sessionStrongDek = null
            pendingStrongDek?.let { Arrays.fill(it, 0.toByte()) }
            pendingStrongDek = null
        }
        TotpGenerator.clearCache()
    }

    fun currentLocked(nowMs: Long = System.currentTimeMillis()): List<TotpAccount> {
        if (isVaultLocked) return emptyList()
        val rows = synchronized(cacheLock) { cachedAccounts } ?: loadFromDiskInternal()
        return if (rows.any { AccountPolicy.expired(it, nowMs) }) commitListLocked(rows, nowMs = nowMs) else rows
    }

    fun loadOrCachedMutable(): MutableList<TotpAccount> = currentLocked().toMutableList()

    fun commitListLocked(
        list: List<TotpAccount>,
        permanent: Set<String> = emptySet(),
        nowMs: Long = System.currentTimeMillis(),
        local: Boolean = true
    ): List<TotpAccount> {
        val (discarded, retained) = AccountVaultHelpers.deduplicateAccounts(list).partition {
            it.isTrashed && (it.id in permanent || AccountPolicy.expired(it, nowMs))
        }
        val sorted = AccountVaultHelpers.sortAccounts(retained)
        if (!persistVaultInternal(sorted)) return synchronized(cacheLock) { cachedAccounts.orEmpty() }
        if (local || discarded.isNotEmpty()) onMutation()
        if (discarded.isNotEmpty()) {
            securityPrefs.recordDeletedAccounts(discarded)
            TotpGenerator.clearCache()
        }
        synchronized(cacheLock) {
            if (isVaultLocked) return emptyList()
            cachedAccounts = sorted
            lastCorruptError = null
            publishVaultError()
        }
        return sorted
    }

    fun loadFromDiskInternal(): List<TotpAccount> {
        if (isVaultLocked) {
            return emptyList()
        }
        val target = when {
            storageFile.exists() -> storageFile
            legacyBackupFile.exists() -> legacyBackupFile
            else -> null
        }
        if (target == null) {
            synchronized(cacheLock) {
                if (isVaultLocked) return emptyList()
                lastCorruptError = null
                lastDecryptWasCorrupt = false
                cachedAccounts = emptyList()
                publishVaultError()
            }
            return emptyList()
        }

        var decryptedBytes: ByteArray? = null
        return try {
            val raw = target.readBytes()
            val (bytes, migrated) = decryptVaultBytes(target, raw)
            decryptedBytes = bytes
            val parsed = AccountVaultHelpers.parseAccountsJsonArray(bytes)
            val deduped = AccountVaultHelpers.deduplicateAccounts(parsed)
            val sorted = AccountVaultHelpers.sortAccounts(deduped)
            synchronized(cacheLock) {
                if (isVaultLocked) return emptyList()
                lastCorruptError = null
                lastDecryptWasCorrupt = false
                cachedAccounts = sorted
                publishVaultError()
            }
            if (migrated || target != storageFile || deduped.size != parsed.size) {
                persistVaultInternal(sorted)
            }
            sorted
        } catch (e: VaultCorruptException) {
            synchronized(cacheLock) {
                lastCorruptError = e.message
                lastDecryptWasCorrupt = true
                publishVaultError()
            }
            emptyList()
        } catch (e: SecurityException) {
            synchronized(cacheLock) {
                cachedAccounts = null
                isVaultLocked = true
                lastDecryptWasCorrupt = false
                lastCorruptError = null
                lastDiskWriteError = e.message ?: "设备或硬件密钥已锁定，请重新认证"
                publishVaultError()
            }
            emptyList()
        } catch (e: Exception) {
            if (KeystoreBlobStore.isKeyAccessFailure(e)) {
                synchronized(cacheLock) {
                    cachedAccounts = null
                    isVaultLocked = true
                    lastDecryptWasCorrupt = false
                    lastCorruptError = null
                    lastDiskWriteError = e.message ?: "设备或硬件密钥已锁定，请重新认证"
                    publishVaultError()
                }
                return emptyList()
            }
            KeystoreBlobStore.isolateCorruptFile(target)
            synchronized(cacheLock) {
                lastDecryptWasCorrupt = true
                lastCorruptError = "读取本地 2FA 金库异常 (${e.message ?: e.javaClass.simpleName})"
                publishVaultError()
            }
            emptyList()
        } finally {
            decryptedBytes?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    private fun decryptVaultBytes(file: File, raw: ByteArray): Pair<ByteArray, Boolean> {
        if (AccountVaultHelpers.isStrongFrame(raw)) {
            val dek = synchronized(cacheLock) { sessionStrongDek }
                ?: throw SecurityException("强生物识别会话尚未解锁，禁止解密本地金库")
            val payload = raw.copyOfRange(AccountVaultHelpers.STRONG_FRAME_MAGIC.size, raw.size)
            return try {
                AeadCipher.decrypt(payload, dek, AccountStorage.STRONG_VAULT_AAD) to false
            } catch (e: Exception) {
                if (isVaultLocked || dek.isDestroyed) throw SecurityException("金库已锁定", e)
                throw e
            }
        }
        return try {
            cipherBackend.readMigrating(file, AccountStorage.VAULT_PURPOSE_AAD)
        } catch (e: VaultCorruptException) {
            if (file == storageFile && legacyBackupFile.exists()) {
                cipherBackend.readMigrating(legacyBackupFile, AccountStorage.VAULT_PURPOSE_AAD).first to true
            } else throw e
        }
    }

    fun persistVaultInternal(
        sorted: List<TotpAccount>,
        strong: Boolean = securityPrefs.isStrongBiometricEnabled(),
        recovering: Boolean = false
    ): Boolean {
        if (isVaultLocked) return false
        if (!recovering && lastCorruptError != null && sorted.isEmpty()) return false
        var plainBytes: ByteArray? = null
        try {
            val jsonArray = JSONArray().apply { sorted.forEach { put(it.toJson()) } }
            plainBytes = jsonArray.toString().toByteArray(Charsets.UTF_8)
            val dek = synchronized(cacheLock) { sessionStrongDek }
            if (strong) {
                if (dek == null || dek.isDestroyed) throw SecurityException("强认证会话已结束")
                val enc = AeadCipher.encryptV2(plainBytes, dek, AccountStorage.STRONG_VAULT_AAD)
                KeystoreBlobStore.writeAtomicRawBytes(storageFile, AccountVaultHelpers.wrapStrongFrame(enc))
            } else {
                cipherBackend.writeV2(storageFile, plainBytes, AccountStorage.VAULT_PURPOSE_AAD)
            }
            lastDiskWriteError = null
            publishVaultError()
            return true
        } catch (e: Exception) {
            lastDiskWriteError = "2FA 金库磁盘写入失败 (${e.message ?: e.javaClass.simpleName})"
            publishVaultError()
            return false
        } finally {
            plainBytes?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    fun savePreOpSnapshotLocked(): Result<Unit> {
        var plainBytes: ByteArray? = null
        return try {
            val current = synchronized(cacheLock) { cachedAccounts } ?: loadFromDiskInternal()
            plainBytes = AccountVaultHelpers.serializeSnapshotPayload(current, securityPrefs.getDeletedTombstones())
            if (preOpSnapshotStore != null) {
                preOpSnapshotStore.saveSnapshot(plainBytes)
            } else {
                cipherBackend.writeV2(preOpSnapshotFile, plainBytes, AccountStorage.PRE_OP_SNAPSHOT_AAD)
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
                return@withLock Result.failure(FileNotFoundException("未找到可用的操作前快照 (${preOpSnapshotFile.name})"))
            }
            var plainBytes: ByteArray? = null
            try {
                val bytes = if (preOpSnapshotStore != null) {
                    preOpSnapshotStore.restoreSnapshot().getOrThrow()
                } else {
                    cipherBackend.readMigrating(preOpSnapshotFile, AccountStorage.PRE_OP_SNAPSHOT_AAD).first
                }
                plainBytes = bytes
                val (accounts, tombs) = AccountVaultHelpers.parseSnapshotPayload(bytes)
                val clean = AccountVaultHelpers.sortAccounts(AccountVaultHelpers.deduplicateAccounts(accounts))
                check(persistVaultInternal(clean, recovering = true)) { "快照还原未写入磁盘" }
                tombs?.let { securityPrefs.setDeletedTombstones(it) }
                onMutation()
                synchronized(cacheLock) {
                    if (isVaultLocked) throw SecurityException("金库已锁定")
                    cachedAccounts = clean
                    lastCorruptError = null
                    publishVaultError()
                }
                TotpGenerator.clearCache()
                Result.success(currentLocked().size)
            } catch (e: Exception) {
                Result.failure(e)
            } finally {
                plainBytes?.let { Arrays.fill(it, 0.toByte()) }
            }
        }
    }

    suspend fun clearVaultErrorAndReset() = withContext(Dispatchers.IO) {
        ioMutex.withLock {
            synchronized(cacheLock) {
                if (lastDecryptWasCorrupt && lastCorruptError != null) {
                    KeystoreBlobStore.isolateCorruptFile(storageFile)
                    storageFile.delete()
                    cachedAccounts = emptyList()
                }
                sessionStrongDek?.close()
                sessionStrongDek = null
                pendingStrongDek?.let { Arrays.fill(it, 0.toByte()) }
                pendingStrongDek = null
                lastDecryptWasCorrupt = false
                lastCorruptError = null
                lastDiskWriteError = null
                publishVaultError()
            }
            securityPrefs.setStrongBiometricEnabled(false, null)
        }
    }
}
