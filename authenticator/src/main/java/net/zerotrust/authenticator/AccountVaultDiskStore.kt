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

    fun loadOrCachedMutable(): MutableList<TotpAccount> =
        (synchronized(cacheLock) { cachedAccounts } ?: loadFromDiskInternal()).toMutableList()

    fun commitListLocked(list: List<TotpAccount>): List<TotpAccount> {
        val sorted = AccountVaultHelpers.sortAccounts(AccountVaultHelpers.deduplicateAccounts(list))
        synchronized(cacheLock) {
            cachedAccounts = sorted
            if (sorted.isNotEmpty()) {
                lastCorruptError = null
                publishVaultError()
            }
        }
        persistVaultInternal(sorted)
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
            if (AccountVaultHelpers.isAuthOrLockException(e)) {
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
            return AeadCipher.decrypt(payload, dek, AccountStorage.STRONG_VAULT_AAD) to false
        }
        return try {
            cipherBackend.readMigrating(file, AccountStorage.VAULT_PURPOSE_AAD)
        } catch (e: VaultCorruptException) {
            if (file == storageFile && legacyBackupFile.exists()) {
                cipherBackend.readMigrating(legacyBackupFile, AccountStorage.VAULT_PURPOSE_AAD).first to true
            } else throw e
        }
    }

    fun persistVaultInternal(sorted: List<TotpAccount>) {
        if (isVaultLocked) return
        if (lastCorruptError != null && sorted.isEmpty()) return
        var plainBytes: ByteArray? = null
        try {
            val jsonArray = JSONArray().apply { sorted.forEach { put(it.toJson()) } }
            plainBytes = jsonArray.toString().toByteArray(Charsets.UTF_8)
            val dek = synchronized(cacheLock) { sessionStrongDek }
            if (securityPrefs.isStrongBiometricEnabled() && dek != null && !dek.isDestroyed) {
                val enc = AeadCipher.encryptV2(plainBytes, dek, AccountStorage.STRONG_VAULT_AAD)
                KeystoreBlobStore.writeAtomicRawBytes(storageFile, AccountVaultHelpers.wrapStrongFrame(enc))
            } else {
                cipherBackend.writeV2(storageFile, plainBytes, AccountStorage.VAULT_PURPOSE_AAD)
            }
            lastDiskWriteError = null
            publishVaultError()
        } catch (e: Exception) {
            lastDiskWriteError = "2FA 金库磁盘写入失败 (${e.message ?: e.javaClass.simpleName})"
            publishVaultError()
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
                tombs?.let { securityPrefs.setDeletedTombstones(it) }
                val clean = AccountVaultHelpers.sortAccounts(AccountVaultHelpers.deduplicateAccounts(accounts))
                synchronized(cacheLock) {
                    cachedAccounts = clean
                    isVaultLocked = false
                    lastCorruptError = null
                    lastDiskWriteError = null
                    publishVaultError()
                }
                persistVaultInternal(clean)
                TotpGenerator.clearCache()
                Result.success(clean.size)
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
