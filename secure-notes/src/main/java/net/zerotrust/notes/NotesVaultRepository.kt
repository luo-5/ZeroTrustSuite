package net.zerotrust.notes

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import net.zerotrust.crypto.AuthBoundKeyManager
import net.zerotrust.crypto.HardwareKeyStoreManager
import net.zerotrust.crypto.KeystoreBlobStore
import net.zerotrust.crypto.LockTimeoutOption
import net.zerotrust.crypto.PreOpSnapshotStore
import net.zerotrust.crypto.SecureBytes
import net.zerotrust.ui.theme.ZeroTrustThemeMode
import java.io.File
import java.security.SecureRandom
import java.util.Arrays

/**
 * 零知识高阶加密存储库 (v3.0)
 * 1. 密钥平滑升级至 `ZT_Notes_Vault_Key_v2` (unlockedDeviceRequired = true, purposeAad = "notes_vault_v2")
 *    与 `ZT_Notes_Bio_Token_Key_v2`，100% 只读兼容历史 V1 数据，绝不删除 V1 别名。
 * 2. 全部磁盘加解密运行在 `Dispatchers.IO`；支持未解锁延迟解密与 `lockVault()` 立即清零内存。
 * 3. 支持可选 `AuthBoundKeyManager` 强生物识别硬件密钥绑定及 `PreOpSnapshotStore` 操作前快照恢复。
 */
class NotesVaultRepository internal constructor(
    filesDir: File,
    cipherBackend: VaultCipherBackend,
    val preferences: NotesPreferences,
    val v2KeyStoreManager: HardwareKeyStoreManager? = null,
    val authBoundKeyManager: AuthBoundKeyManager? = null,
    preOpSnapshotStore: PreOpSnapshotStore? = null,
    initiallyLocked: Boolean = false,
    internal val clock: () -> Long = System::currentTimeMillis
) {
    interface VaultCipherBackend {
        fun readVaultMigrating(file: File, purposeAad: ByteArray): Pair<ByteArray, Boolean>
        fun writeVaultV2(file: File, plainBytes: ByteArray, purposeAad: ByteArray)
        fun readBioTokenMigrating(file: File, purposeAad: ByteArray): Pair<ByteArray, Boolean>
        fun writeBioTokenV2(file: File, plainBytes: ByteArray, purposeAad: ByteArray)
    }

    constructor(context: Context) : this(
        filesDir = context.applicationContext.filesDir,
        v2VaultManager = HardwareKeyStoreManager(V2_VAULT_KEY_ALIAS, unlockedDeviceRequired = true),
        legacyVaultManager = HardwareKeyStoreManager(LEGACY_VAULT_KEY_ALIAS, unlockedDeviceRequired = false),
        v2BioManager = HardwareKeyStoreManager(V2_BIO_TOKEN_KEY_ALIAS, unlockedDeviceRequired = true),
        legacyBioManager = HardwareKeyStoreManager(LEGACY_BIO_TOKEN_KEY_ALIAS, unlockedDeviceRequired = false),
        context = context.applicationContext
    )

    private constructor(
        filesDir: File,
        v2VaultManager: HardwareKeyStoreManager,
        legacyVaultManager: HardwareKeyStoreManager,
        v2BioManager: HardwareKeyStoreManager,
        legacyBioManager: HardwareKeyStoreManager,
        context: Context
    ) : this(
        filesDir = filesDir,
        cipherBackend = KeystoreVaultCipherBackend(
            v2VaultManager = v2VaultManager,
            legacyVaultManager = legacyVaultManager,
            v2BioManager = v2BioManager,
            legacyBioManager = legacyBioManager
        ),
        preferences = NotesPreferences(
            context = context,
            secretEncryptor = { plain, aad -> KeystoreBlobStore.encryptToBytesV2(v2VaultManager, plain, aad) },
            secretDecryptor = { frame, aad -> KeystoreBlobStore.decryptFromBytesV2(v2VaultManager, frame, aad) }
        ),
        v2KeyStoreManager = v2VaultManager,
        authBoundKeyManager = AuthBoundKeyManager(STRONG_BIO_KEY_ALIAS),
        preOpSnapshotStore = PreOpSnapshotStore(
            snapshotFile = File(filesDir, PRE_OP_SNAPSHOT_NAME),
            v2KeyStoreManager = v2VaultManager,
            legacyV1KeyStoreManager = legacyVaultManager,
            purposeAad = PRE_OP_SNAPSHOT_AAD
        ),
        initiallyLocked = NotesPreferences(context).shouldStartLocked()
    )

    private val diskStore = NotesVaultDiskStore(
        vaultFile = File(filesDir, VAULT_FILE_NAME),
        hardwareDekFile = File(filesDir, HARDWARE_DEK_FILE_NAME),
        metaFile = File(filesDir, VAULT_META_FILE_NAME),
        bioTokenFile = File(filesDir, BIO_TOKEN_FILE_NAME),
        preOpSnapshotFile = File(filesDir, PRE_OP_SNAPSHOT_NAME),
        cipherBackend = cipherBackend,
        preferences = preferences,
        preOpSnapshotStore = preOpSnapshotStore,
        initiallyLocked = initiallyLocked, clock = clock
    )

    val mutationMutex = Mutex()
    internal var onMutation: () -> Unit by diskStore::onMutation
    internal var onExpired: (Set<String>) -> Unit by diskStore::onExpired
    @Volatile internal var editingNoteId: () -> String? = { null }
    val vaultErrorFlow: StateFlow<String?> = diskStore.vaultErrorFlow

    fun getLastVaultError(): String? = diskStore.lastCorruptError ?: diskStore.lastDiskWriteError
    fun isLocked(): Boolean = diskStore.isVaultLocked
    fun isUnlocked(): Boolean = !diskStore.isVaultLocked && (diskStore.sessionDek != null || diskStore.sessionStrongDek != null)
    fun hasPreOpSnapshot(): Boolean = diskStore.hasPreOpSnapshot()
    fun getPreOpSnapshotTimestamp(): Long? = diskStore.getPreOpSnapshotTimestamp()

    fun lockVault() = diskStore.evictMemoryCache()

    internal fun debugHasInMemoryNotes(): Boolean =
        synchronized(diskStore.cacheLock) { diskStore.cachedNotes != null }

    internal fun debugHasSessionDek(): Boolean =
        synchronized(diskStore.cacheLock) {
            diskStore.sessionDek != null || diskStore.sessionStrongDek != null
        }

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
                val copy = diskStore.pendingStrongDek?.copyOf()
                diskStore.pendingStrongDek?.let { Arrays.fill(it, 0.toByte()) }
                diskStore.pendingStrongDek = null
                copy
            } ?: return@withLock false

            try {
                val currentNotes = diskStore.currentLocked()
                synchronized(diskStore.cacheLock) {
                    if (diskStore.isVaultLocked) return@withLock false
                    diskStore.sessionStrongDek?.close()
                    diskStore.sessionStrongDek = SecureBytes(pending.copyOf())
                }
                if (optionalPinForFallback != null && optionalPinForFallback.isNotEmpty()) {
                    preferences.saveStrongBioPinBackup(pending, optionalPinForFallback)
                }

                if (!diskStore.persistVaultInternal(currentNotes, strong = true)) {
                    synchronized(diskStore.cacheLock) {
                        diskStore.sessionStrongDek?.close()
                        diskStore.sessionStrongDek = null
                    }
                    return@withLock false
                }
                preferences.setStrongBiometricEnabled(true, wrappedFrame)
                preferences.setAppStartupLockEnabled(true)
            } finally {
                pending.fill(0)
            }
            true
        }
    }

    suspend fun disableStrongBiometricVault(): Boolean = withContext(Dispatchers.IO) {
        diskStore.ioMutex.withLock {
            val currentNotes = diskStore.currentLocked()
            if (!diskStore.persistVaultInternal(currentNotes, strong = false)) return@withLock false
            preferences.setStrongBiometricEnabled(false, null)
            synchronized(diskStore.cacheLock) {
                diskStore.sessionStrongDek?.close()
                diskStore.sessionStrongDek = null
            }
            true
        }
    }

    suspend fun unlockAndLoadNotes(isCurrent: () -> Boolean = { true }): List<SecureNote> = withContext(Dispatchers.IO) {
        diskStore.ioMutex.withLock {
            synchronized(diskStore.cacheLock) {
                if (!isCurrent()) return@withLock emptyList()
                diskStore.isVaultLocked = false
            }
            diskStore.currentLocked()
        }
    }

    suspend fun loadNotes(): List<SecureNote> = withContext(Dispatchers.IO) {
        diskStore.ioMutex.withLock {
            if (diskStore.isVaultLocked) return@withLock emptyList()
            diskStore.currentLocked()
        }
    }

    /** Read notes and their deletion metadata under the same mutation lock for every transfer. */
    internal suspend fun snapshotForTransfer(): SyncManager.UnpackedVaultData = mutationMutex.withLock {
        val current = loadNotes()
        check(!isLocked() && getLastVaultError() == null) { "无法读取已解锁金库" }
        SyncManager.UnpackedVaultData(current, getDeletedNoteIds(), getExpiredNoteIds())
    }

    suspend fun saveNotes(
        notes: List<SecureNote>, deleted: Set<String>? = null, twoWaySync: Boolean = false,
        expiredIds: Set<String> = emptySet()
    ) = withContext(Dispatchers.IO) {
        diskStore.ioMutex.withLock {
            if (diskStore.isVaultLocked) return@withLock
            if (diskStore.cachedNotes == null) diskStore.currentLocked()
            if (diskStore.cachedNotes == null || diskStore.lastCorruptError != null || isLocked()) return@withLock
            diskStore.commitCleanLocked(notes, deleted ?: preferences.getDeletedNoteIds(), expiredIds, twoWaySync)
            Unit
        }
    }

    suspend fun recoverVaultFromLockedState(
        notes: List<SecureNote>,
        tombstones: Collection<String>,
        expiredIds: Set<String> = emptySet()
    ): List<SecureNote> = withContext(Dispatchers.IO) {
        diskStore.ioMutex.withLock {
            val expired = preferences.getExpiredNoteIds() + expiredIds + NoteExpiry.dueIds(notes, clock())
            val deleted = preferences.getDeletedNoteIds() + tombstones + expired
            val clean = notes.filterNot { it.isEffectivelyBlank() || it.id in deleted }
            synchronized(diskStore.cacheLock) { diskStore.isVaultLocked = false }
            if (!diskStore.persistVaultInternal(clean, strong = false, recovering = true, deleted = deleted, expired = expired)) {
                lockVault()
                error("恢复写入失败，已保留原金库")
            }
            preferences.setStrongBiometricEnabled(false, null)
            preferences.mergeDeletedNoteIds(tombstones)
            diskStore.recordExpiryLocked(expired - preferences.getExpiredNoteIds())
            onMutation()
            synchronized(diskStore.cacheLock) {
                check(!diskStore.isVaultLocked) { "金库已锁定" }
                diskStore.sessionStrongDek?.close()
                diskStore.sessionStrongDek = null
                diskStore.pendingStrongDek?.fill(0)
                diskStore.pendingStrongDek = null
                diskStore.lastCorruptError = null
                diskStore.cachedNotes = clean
                diskStore.publishVaultError()
            }
            clean
        }
    }

    fun savePinAndSyncStrongBackup(pinChars: CharArray): Boolean {
        val clean = net.zerotrust.crypto.CharUtils.trimChars(pinChars)
        if (clean.size < NotesPreferences.MIN_PIN_LENGTH) {
            Arrays.fill(clean, '\u0000')
            return false
        }
        return try {
            val saved = preferences.setPrivacyPin(clean)
            if (saved && preferences.isStrongBiometricEnabled()) {
                val strongCopy = synchronized(diskStore.cacheLock) { diskStore.sessionStrongDek?.copyData() }
                if (strongCopy != null) {
                    try {
                        preferences.saveStrongBioPinBackup(strongCopy, clean)
                    } finally {
                        Arrays.fill(strongCopy, 0.toByte())
                    }
                }
            }
            saved
        } finally {
            Arrays.fill(clean, '\u0000')
        }
    }

    suspend fun savePreOpSnapshot(): Result<Unit> = withContext(Dispatchers.IO) {
        diskStore.ioMutex.withLock { diskStore.savePreOpSnapshotLocked() }
    }

    suspend fun restorePreOpSnapshot(): Result<Int> = diskStore.restorePreOpSnapshot().onSuccess { onMutation() }

    suspend fun clearVaultErrorAndReset() = diskStore.clearVaultErrorAndReset()

    fun getThemeMode(): ZeroTrustThemeMode = preferences.getThemeMode()
    fun setThemeMode(mode: ZeroTrustThemeMode) = preferences.setThemeMode(mode)
    fun isGridView(): Boolean = preferences.isGridView()
    fun setGridView(isGrid: Boolean) = preferences.setGridView(isGrid)
    fun isAppStartupLockEnabled(): Boolean = preferences.isAppStartupLockEnabled()
    fun setAppStartupLockEnabled(enabled: Boolean) = preferences.setAppStartupLockEnabled(enabled)
    fun getLockTimeoutOption(): LockTimeoutOption = preferences.getLockTimeoutOption()
    fun setLockTimeoutOption(option: LockTimeoutOption) = preferences.setLockTimeoutOption(option)
    fun hasCustomPrivacyPin(): Boolean = preferences.hasCustomPrivacyPin()
    fun setPrivacyPin(pinChars: CharArray): Boolean = preferences.setPrivacyPin(pinChars)
    fun verifyPrivacyPin(pinChars: CharArray): Boolean = preferences.verifyPrivacyPin(pinChars)
    fun clearPrivacyPin(): Boolean = preferences.clearPrivacyPin()
    fun getCustomLabels(): List<String> = preferences.getCustomLabels()
    fun addCustomLabel(label: String): List<String> = preferences.addCustomLabel(label)
    internal fun getExpiredNoteIds(): Set<String> = preferences.getExpiredNoteIds()
    fun getDeletedNoteIds(): Set<String> = preferences.getDeletedNoteIds()
    fun recordDeletedNoteId(id: String) = preferences.recordDeletedNoteId(id)
    fun mergeDeletedNoteIds(ids: Collection<String>) = preferences.mergeDeletedNoteIds(ids)
    fun removeDeletedNoteIds(ids: Collection<String>) = preferences.removeDeletedNoteIds(ids)
    fun getSyncBaselineHashes(): Map<String, String> = preferences.getSyncBaselineHashes()
    fun saveSyncBaselineHashes(notes: List<SecureNote>) = preferences.saveSyncBaselineHashes(notes)

    companion object {
        const val LEGACY_VAULT_KEY_ALIAS = "ZT_Notes_Vault_Key"
        const val V2_VAULT_KEY_ALIAS = "ZT_Notes_Vault_Key_v2"
        const val LEGACY_BIO_TOKEN_KEY_ALIAS = "ZT_Notes_Bio_Token_Key"
        const val V2_BIO_TOKEN_KEY_ALIAS = "ZT_Notes_Bio_Token_Key_v2"
        const val STRONG_BIO_KEY_ALIAS = "ZT_Notes_StrongBio_Key"

        const val VAULT_FILE_NAME = "notes_vault.enc"
        const val HARDWARE_DEK_FILE_NAME = "hardware_dek.enc"
        const val VAULT_META_FILE_NAME = "vault_meta.json"
        const val BIO_TOKEN_FILE_NAME = "bio_token.enc"
        const val PRE_OP_SNAPSHOT_NAME = "notes_vault.pre_op.bak"

        val VAULT_PURPOSE_AAD = "notes_vault_v2".toByteArray(Charsets.UTF_8)
        val BIO_TOKEN_PURPOSE_AAD = "notes_bio_token_v2".toByteArray(Charsets.UTF_8)
        val PRE_OP_SNAPSHOT_AAD = "notes_pre_op_snapshot_v2".toByteArray(Charsets.UTF_8)
        val STRONG_VAULT_AAD = "notes_vault_strong_v2".toByteArray(Charsets.UTF_8)

        const val TRASH_RETENTION_DAYS = 30L
        const val TRASH_RETENTION_MS = TRASH_RETENTION_DAYS * 24L * 60L * 60L * 1000L

        data class TrashPurgeResult(
            val keptNotes: List<SecureNote>,
            val purgedIds: List<String>
        )

        fun purgeExpiredTrashedNotes(
            notes: List<SecureNote>,
            nowMs: Long = System.currentTimeMillis(),
            retentionMs: Long = TRASH_RETENTION_MS
        ): TrashPurgeResult {
            val kept = ArrayList<SecureNote>(notes.size)
            val purged = ArrayList<String>()
            for (note in notes) {
                val trashAnchor = if (note.trashedAt > 0L) note.trashedAt else note.updatedAt
                val isExpired = note.isTrashed && trashAnchor > 0L && (nowMs - trashAnchor > retentionMs)
                if (isExpired) purged.add(note.id) else kept.add(note)
            }
            return TrashPurgeResult(keptNotes = kept, purgedIds = purged)
        }
    }
}

internal class KeystoreVaultCipherBackend(
    private val v2VaultManager: HardwareKeyStoreManager,
    private val legacyVaultManager: HardwareKeyStoreManager,
    private val v2BioManager: HardwareKeyStoreManager,
    private val legacyBioManager: HardwareKeyStoreManager
) : NotesVaultRepository.VaultCipherBackend {
    override fun readVaultMigrating(file: File, purposeAad: ByteArray): Pair<ByteArray, Boolean> =
        KeystoreBlobStore.readEncryptedFileMigrating(file, v2VaultManager, legacyVaultManager, purposeAad)

    override fun writeVaultV2(file: File, plainBytes: ByteArray, purposeAad: ByteArray) =
        KeystoreBlobStore.writeAtomicEncryptedFileV2(file, v2VaultManager, plainBytes, purposeAad)

    override fun readBioTokenMigrating(file: File, purposeAad: ByteArray): Pair<ByteArray, Boolean> =
        KeystoreBlobStore.readEncryptedFileMigrating(file, v2BioManager, legacyBioManager, purposeAad)

    override fun writeBioTokenV2(file: File, plainBytes: ByteArray, purposeAad: ByteArray) =
        KeystoreBlobStore.writeAtomicEncryptedFileV2(file, v2BioManager, plainBytes, purposeAad)
}
