package net.zerotrust.authenticator

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import net.zerotrust.authenticator.AccountVaultHelpers.withCounterFloor
import net.zerotrust.authenticator.migration.TokenImportPlan
import net.zerotrust.crypto.AuthBoundKeyManager
import net.zerotrust.crypto.HardwareKeyStoreManager
import net.zerotrust.crypto.KeystoreBlobStore
import net.zerotrust.crypto.PreOpSnapshotStore
import net.zerotrust.crypto.SecureBytes
import java.io.File
import java.security.SecureRandom
import java.util.Arrays

/**
 * 2FA 账号硬件安全存储库 (v3.0)
 * 1. 密钥升级至 `ZT_Auth_Vault_Key_v2` (unlockedDeviceRequired = true, purposeAad = "auth_vault_v2")，
 *    透明迁移 `ZT_Auth_Vault_Key` / `accounts_vault.enc` / `.enc.bak`，绝不删除 V1 别名。
 * 2. 全部磁盘加解密迁入 `Dispatchers.IO`；支持未解锁延迟解密与上锁彻底清零内存。
 */
class AccountStorage internal constructor(
    filesDir: File,
    cipherBackend: VaultCipherBackend,
    val securityPrefs: AuthSecurityPreferences,
    val v2KeyStoreManager: HardwareKeyStoreManager? = null,
    val authBoundKeyManager: AuthBoundKeyManager? = null,
    preOpSnapshotStore: PreOpSnapshotStore? = null,
    initiallyLocked: Boolean = false
) {
    interface VaultCipherBackend {
        fun readMigrating(file: File, purposeAad: ByteArray): Pair<ByteArray, Boolean>
        fun writeV2(file: File, plainBytes: ByteArray, purposeAad: ByteArray)
        fun encryptBytesV2(plainBytes: ByteArray, purposeAad: ByteArray): ByteArray
        fun decryptBytesV2(framedBytes: ByteArray, purposeAad: ByteArray): ByteArray
    }

    constructor(context: Context) : this(
        filesDir = context.applicationContext.filesDir,
        v2Manager = HardwareKeyStoreManager(V2_VAULT_KEY_ALIAS, unlockedDeviceRequired = true),
        legacyManager = HardwareKeyStoreManager(LEGACY_VAULT_KEY_ALIAS, unlockedDeviceRequired = false),
        context = context.applicationContext
    )

    private constructor(
        filesDir: File,
        v2Manager: HardwareKeyStoreManager,
        legacyManager: HardwareKeyStoreManager,
        context: Context,
        securityPrefs: AuthSecurityPreferences = AuthSecurityPreferences.create(
            context = context,
            secretEncryptor = { plain, aad -> KeystoreBlobStore.encryptToBytesV2(v2Manager, plain, aad) },
            secretDecryptor = { frame, aad -> KeystoreBlobStore.decryptFromBytesV2(v2Manager, frame, aad) }
        )
    ) : this(
        filesDir = filesDir,
        cipherBackend = KeystoreVaultCipherBackend(v2Manager, legacyManager),
        securityPrefs = securityPrefs,
        v2KeyStoreManager = v2Manager,
        authBoundKeyManager = AuthBoundKeyManager(STRONG_BIO_KEY_ALIAS),
        preOpSnapshotStore = PreOpSnapshotStore(
            snapshotFile = File(filesDir, PRE_MERGE_BACKUP_NAME),
            v2KeyStoreManager = v2Manager,
            legacyV1KeyStoreManager = legacyManager,
            purposeAad = PRE_OP_SNAPSHOT_AAD
        ),
        initiallyLocked = securityPrefs.shouldStartLocked()
    )

    private val diskStore = AccountVaultDiskStore(
        storageFile = File(filesDir, VAULT_FILE_NAME),
        legacyBackupFile = File(filesDir, LEGACY_VAULT_BAK_NAME),
        preOpSnapshotFile = File(filesDir, PRE_MERGE_BACKUP_NAME),
        cipherBackend = cipherBackend,
        securityPrefs = securityPrefs,
        preOpSnapshotStore = preOpSnapshotStore,
        initiallyLocked = initiallyLocked
    )

    val vaultErrorFlow: StateFlow<String?> = diskStore.vaultErrorFlow

    data class ResolvedMergeResult(
        val addedCount: Int,
        val updatedCount: Int,
        val restoredCount: Int
    )

    fun getLastVaultError(): String? = diskStore.lastCorruptError ?: diskStore.lastDiskWriteError
    fun isLocked(): Boolean = diskStore.isVaultLocked
    fun hasUnlockedVault() = !isLocked() && diskStore.cachedAccounts != null && getLastVaultError() == null
    internal fun observeMutations(callback: () -> Unit) { diskStore.onMutation = callback }
    fun hasPreOpSnapshot(): Boolean = diskStore.hasPreOpSnapshot()
    fun getPreOpSnapshotTimestamp(): Long? = diskStore.getPreOpSnapshotTimestamp()
    fun evictMemoryCache() = diskStore.evictMemoryCache()
    fun lockVault() = diskStore.evictMemoryCache()

    internal fun debugHasInMemoryAccounts(): Boolean =
        synchronized(diskStore.cacheLock) { diskStore.cachedAccounts != null }

    fun preparePendingStrongDek(): ByteArray {
        val fresh = ByteArray(32).also { SecureRandom().nextBytes(it) }
        synchronized(diskStore.cacheLock) {
            diskStore.pendingStrongDek?.let { Arrays.fill(it, 0.toByte()) }
            diskStore.pendingStrongDek = fresh.copyOf()
        }
        return fresh
    }

    fun acceptUnwrappedStrongKey(rawKeyBytes: ByteArray) {
        synchronized(diskStore.cacheLock) {
            diskStore.sessionStrongDek?.close()
            diskStore.sessionStrongDek = SecureBytes(rawKeyBytes.copyOf())
        }
    }

    suspend fun enableStrongBiometricVault(
        wrappedFrame: ByteArray,
        optionalPinForFallback: CharArray? = null
    ): Boolean = withContext(Dispatchers.IO) {
        diskStore.ioMutex.withLock {
            val pending = synchronized(diskStore.cacheLock) {
                val p = diskStore.pendingStrongDek?.copyOf()
                diskStore.pendingStrongDek?.let { Arrays.fill(it, 0.toByte()) }
                diskStore.pendingStrongDek = null
                p
            } ?: return@withLock false

            try {
                val currentAccounts = synchronized(diskStore.cacheLock) { diskStore.cachedAccounts }
                    ?: diskStore.loadFromDiskInternal()
                synchronized(diskStore.cacheLock) {
                    if (diskStore.isVaultLocked) return@withLock false
                    diskStore.sessionStrongDek?.close()
                    diskStore.sessionStrongDek = SecureBytes(pending.copyOf())
                }
                if (optionalPinForFallback != null && optionalPinForFallback.isNotEmpty()) {
                    securityPrefs.saveStrongBioPinBackup(pending, optionalPinForFallback)
                }

                if (!diskStore.persistVaultInternal(currentAccounts, strong = true)) {
                    synchronized(diskStore.cacheLock) {
                        diskStore.sessionStrongDek?.close()
                        diskStore.sessionStrongDek = null
                    }
                    return@withLock false
                }
                securityPrefs.setStrongBiometricEnabled(true, wrappedFrame)
                securityPrefs.setStartupLockEnabled(true)
            } finally {
                pending.fill(0)
            }
            true
        }
    }

    suspend fun disableStrongBiometricVault(): Boolean = withContext(Dispatchers.IO) {
        diskStore.ioMutex.withLock {
            val currentAccounts = synchronized(diskStore.cacheLock) { diskStore.cachedAccounts }
                ?: diskStore.loadFromDiskInternal()
            if (!diskStore.persistVaultInternal(currentAccounts, strong = false)) return@withLock false
            securityPrefs.setStrongBiometricEnabled(false, null)
            synchronized(diskStore.cacheLock) {
                diskStore.sessionStrongDek?.close()
                diskStore.sessionStrongDek = null
            }
            true
        }
    }

    suspend fun unlockAndLoadAccounts(isCurrent: () -> Boolean = { true }): List<TotpAccount> = withContext(Dispatchers.IO) {
        diskStore.ioMutex.withLock {
            synchronized(diskStore.cacheLock) {
                if (!isCurrent()) return@withLock emptyList()
                diskStore.isVaultLocked = false
            }
            diskStore.currentLocked()
        }
    }

    suspend fun loadAccounts(): List<TotpAccount> = withContext(Dispatchers.IO) {
        diskStore.ioMutex.withLock {
            diskStore.currentLocked()
        }
    }

    suspend fun savePinAndSyncStrongBackup(pinChars: CharArray): Boolean = withContext(Dispatchers.IO) {
        diskStore.ioMutex.withLock {
            if (!securityPrefs.savePin(pinChars)) return@withLock false
            if (securityPrefs.isStrongBiometricEnabled()) {
                val dek = synchronized(diskStore.cacheLock) { diskStore.sessionStrongDek }
                if (dek != null && !dek.isDestroyed) {
                    dek.useBytes { rawDek ->
                        securityPrefs.wrapStrongDekWithPin(rawDek, pinChars)
                    }
                }
            }
            true
        }
    }

    suspend fun recoverVaultFromLockedState(
        accounts: List<TotpAccount>,
        tombstones: Set<String>
    ): List<TotpAccount> = withContext(Dispatchers.IO) {
        diskStore.ioMutex.withLock {
            val clean = AccountVaultHelpers.sortAccounts(AccountVaultHelpers.deduplicateAccounts(accounts))
            synchronized(diskStore.cacheLock) { diskStore.isVaultLocked = false }
            if (!diskStore.persistVaultInternal(clean, strong = false, recovering = true)) {
                lockVault()
                error("恢复写入失败，已保留原金库")
            }
            securityPrefs.setStrongBiometricEnabled(false, null)
            securityPrefs.setDeletedTombstones(tombstones)
            diskStore.onMutation()
            TotpGenerator.clearCache()
            synchronized(diskStore.cacheLock) {
                check(!diskStore.isVaultLocked) { "金库已锁定" }
                diskStore.sessionStrongDek?.close()
                diskStore.sessionStrongDek = null
                diskStore.pendingStrongDek?.fill(0)
                diskStore.pendingStrongDek = null
                diskStore.lastDecryptWasCorrupt = false
                diskStore.lastCorruptError = null
                diskStore.cachedAccounts = clean
                diskStore.publishVaultError()
            }
            diskStore.currentLocked()
        }
    }

    suspend fun saveAccounts(accounts: List<TotpAccount>) = withContext(Dispatchers.IO) {
        diskStore.ioMutex.withLock {
            if (diskStore.isVaultLocked) return@withLock
            if (diskStore.lastCorruptError != null && accounts.isEmpty()) return@withLock
            diskStore.commitListLocked(accounts)
        }
    }

    suspend fun saveAccount(account: TotpAccount): List<TotpAccount> = withContext(Dispatchers.IO) {
        diskStore.ioMutex.withLock {
            if (diskStore.isVaultLocked) return@withLock emptyList()
            val list = diskStore.loadOrCachedMutable()
            val fp = account.normalizedFingerprint()
            val idx = list.indexOfFirst { it.id == account.id || it.normalizedFingerprint() == fp }
            val now = System.currentTimeMillis()
            if (idx >= 0) {
                val existing = list[idx]
                list[idx] = account.withCounterFloor(existing).copy(
                    id = existing.id,
                    isPinned = account.isPinned || existing.isPinned,
                    updatedAt = now
                )
            } else {
                list.add(0, account.copy(updatedAt = now))
            }
            diskStore.commitListLocked(list).also {
                if (getLastVaultError() == null && !isLocked()) securityPrefs.clearDeletedTombstone(account)
            }
        }
    }

    suspend fun updateAccount(updatedAccount: TotpAccount): List<TotpAccount> = withContext(Dispatchers.IO) {
        diskStore.ioMutex.withLock {
            if (diskStore.isVaultLocked) return@withLock emptyList()
            val list = diskStore.loadOrCachedMutable()
            val idx = list.indexOfFirst { it.id == updatedAccount.id }
            if (idx >= 0) {
                list[idx] = updatedAccount.withCounterFloor(list[idx]).copy(updatedAt = System.currentTimeMillis())
                diskStore.commitListLocked(list)
            } else list
        }
    }

    suspend fun incrementHotpCounter(id: String): List<TotpAccount> = withContext(Dispatchers.IO) {
        diskStore.ioMutex.withLock {
            if (diskStore.isVaultLocked) return@withLock emptyList()
            val list = diskStore.loadOrCachedMutable()
            val idx = list.indexOfFirst { it.id == id }
            if (idx >= 0 && list[idx].otpType == OtpType.HOTP && list[idx].counter < Long.MAX_VALUE) {
                list[idx] = list[idx].copy(counter = list[idx].counter + 1L, updatedAt = System.currentTimeMillis())
                diskStore.commitListLocked(list)
            } else list
        }
    }

    suspend fun moveAccount(id: String, moveUp: Boolean): List<TotpAccount> = withContext(Dispatchers.IO) {
        diskStore.ioMutex.withLock {
            if (diskStore.isVaultLocked) return@withLock emptyList()
            val list = diskStore.loadOrCachedMutable()
            val idx = list.indexOfFirst { it.id == id }
            if (idx < 0) return@withLock list
            val targetIdx = if (moveUp) idx - 1 else idx + 1
            if (targetIdx !in list.indices || list[idx].isPinned != list[targetIdx].isPinned) return@withLock list
            val tmp = list[idx]
            list[idx] = list[targetIdx]
            val latest = list.maxOf { it.updatedAt }.coerceAtMost(Long.MAX_VALUE - 1)
            list[targetIdx] = tmp.copy(updatedAt = maxOf(System.currentTimeMillis(), latest + 1))
            diskStore.commitListLocked(list)
        }
    }

    suspend fun deleteAccount(id: String, nowMs: Long = System.currentTimeMillis()): List<TotpAccount> =
        setTrashed(id, true, nowMs)

    suspend fun restoreAccount(id: String, nowMs: Long = System.currentTimeMillis()): List<TotpAccount> =
        setTrashed(id, false, nowMs)

    private suspend fun setTrashed(id: String, trash: Boolean, nowMs: Long): List<TotpAccount> =
        withContext(Dispatchers.IO) {
            diskStore.ioMutex.withLock {
                if (isLocked()) return@withLock emptyList()
                val list = diskStore.currentLocked(nowMs).toMutableList()
                val idx = list.indexOfFirst { it.id == id }
                if (idx < 0 || list[idx].isTrashed == trash) return@withLock list
                list[idx] = AccountPolicy.move(list[idx], trash, nowMs)
                TotpGenerator.clearCache()
                diskStore.commitListLocked(list, nowMs = nowMs)
            }
        }

    suspend fun permanentlyDeleteAccounts(ids: Set<String>): List<TotpAccount> = withContext(Dispatchers.IO) {
        diskStore.ioMutex.withLock {
            if (isLocked()) return@withLock emptyList()
            val list = diskStore.currentLocked()
            if (list.none { it.isTrashed && it.id in ids }) return@withLock list
            diskStore.commitListLocked(list, permanent = ids)
        }
    }

    suspend fun importQrAccounts(incoming: List<TotpAccount>): Pair<Int, Int> =
        importTokens(incoming).let { it.added to it.advanced }

    suspend fun importTokens(incoming: List<TotpAccount>): TokenImportPlan = withContext(Dispatchers.IO) {
        diskStore.ioMutex.withLock {
            check(!isLocked())
            val local = diskStore.loadOrCachedMutable()
            check(!isLocked() && diskStore.lastCorruptError == null)
            val plan = TokenImportPlan.create(local, incoming)
            if (plan.added == 0 && plan.advanced == 0) return@withLock plan
            diskStore.savePreOpSnapshotLocked().getOrThrow()
            check(!isLocked())
            val persisted = diskStore.commitListLocked(plan.accounts)
            check(!isLocked() && getLastVaultError() == null)
            if (securityPrefs.getDeletedTombstones().isNotEmpty()) {
                incoming.forEach(securityPrefs::clearDeletedTombstone)
            }
            plan.copy(accounts = persisted)
        }
    }

    suspend fun savePreOpSnapshot(): Result<Unit> = withContext(Dispatchers.IO) {
        diskStore.ioMutex.withLock {
            if (diskStore.isVaultLocked) {
                return@withLock Result.failure(SecurityException("金库已锁定，禁止保存操作前快照"))
            }
            diskStore.savePreOpSnapshotLocked()
        }
    }

    suspend fun restorePreOpSnapshot(): Result<Int> {
        if (diskStore.isVaultLocked) {
            return Result.failure(SecurityException("金库已锁定，禁止恢复操作前快照"))
        }
        return diskStore.restorePreOpSnapshot()
    }

    suspend fun applyResolvedMerge(
        toAdd: List<TotpAccount>,
        toUpdate: List<TotpAccount>,
        toRestore: List<TotpAccount>,
        expectedLocal: List<TotpAccount>? = null,
        remoteTombstones: Set<String> = emptySet(),
        confirmedDeletedIds: Set<String> = emptySet(),
        twoWaySync: Boolean = false,
        remoteOrder: List<TotpAccount> = emptyList()
    ): ResolvedMergeResult = withContext(Dispatchers.IO) {
        diskStore.ioMutex.withLock {
            diskStore.commitMerge(
                securityPrefs, toAdd, toUpdate, toRestore, expectedLocal, remoteTombstones, confirmedDeletedIds,
                twoWaySync, remoteOrder
            )
        }
    }

    suspend fun clearVaultErrorAndReset() = diskStore.clearVaultErrorAndReset()

    companion object {
        const val LEGACY_VAULT_KEY_ALIAS = "ZT_Auth_Vault_Key"
        const val V2_VAULT_KEY_ALIAS = "ZT_Auth_Vault_Key_v2"
        const val STRONG_BIO_KEY_ALIAS = "ZT_Auth_StrongBio_Key"
        const val VAULT_FILE_NAME = "accounts_vault.enc"
        const val LEGACY_VAULT_BAK_NAME = "accounts_vault.enc.bak"
        const val PRE_MERGE_BACKUP_NAME = "accounts_vault.pre_merge.bak"

        val VAULT_PURPOSE_AAD = "auth_vault_v2".toByteArray(Charsets.UTF_8)
        val PRE_OP_SNAPSHOT_AAD = "auth_pre_op_snapshot_v2".toByteArray(Charsets.UTF_8)
        val STRONG_VAULT_AAD = "auth_vault_strong_v2".toByteArray(Charsets.UTF_8)
    }
}
