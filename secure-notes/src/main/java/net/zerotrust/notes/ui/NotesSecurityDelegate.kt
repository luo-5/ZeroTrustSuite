package net.zerotrust.notes.ui

import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import net.zerotrust.crypto.BiometricCryptoHelper
import net.zerotrust.crypto.LockTimeoutOption
import net.zerotrust.crypto.MonotonicAutoLockController
import net.zerotrust.notes.NotesVaultRepository
import net.zerotrust.notes.SecureNote
import net.zerotrust.notes.sync.NotesSyncCoordinator
import net.zerotrust.ui.lock.RecoveryPinOutcome
import net.zerotrust.ui.theme.ZeroTrustThemeMode
import java.util.Arrays

/**
 * 记事本安全、锁屏与密钥状态管理代理
 */
internal class NotesSecurityDelegate(
    private val context: Context,
    private val scope: CoroutineScope,
    private val repo: NotesVaultRepository,
    private val syncCoordinator: NotesSyncCoordinator,
    private val autoLockController: MonotonicAutoLockController,
    private val sessionGuard: NotesSessionGuard,
    private val syncDelegate: NotesSyncDelegate,
    private val onLock: () -> Unit,
    private val uiState: MutableStateFlow<NotesUiState>
) {

    fun onAppBackgrounded(
        isChangingConfigurations: Boolean,
        activeDirtyDraft: SecureNote?,
        flushDirtyDraft: (SecureNote) -> Unit,
    ) {
        if (isChangingConfigurations || uiState.value.isLocked) return
        if (uiState.value.startupLockEnabled) {
            autoLockController.onBackgrounded(false)
            if (autoLockController.timeoutOption == LockTimeoutOption.IMMEDIATE) {
                lockVaultNow(activeDirtyDraft)
                return
            }
        }
        if (activeDirtyDraft != null) flushDirtyDraft(activeDirtyDraft)
    }

    fun onAppForegrounded(
        isChangingConfigurations: Boolean,
        activeDirtyDraft: SecureNote?,
    ) {
        if (!uiState.value.startupLockEnabled) return
        autoLockController.onForegrounded(isChangingConfigurations) {
            lockVaultNow(activeDirtyDraft)
        }
    }

    fun lockVaultNow(
        activeDirtyDraft: SecureNote?,
        isManualTrigger: Boolean = false
    ) {
        if (uiState.value.isLocked) return
        val prefs = repo.preferences
        if (isManualTrigger &&
            !prefs.hasCustomPrivacyPin() &&
            !prefs.isStrongBiometricEnabled() &&
            !BiometricCryptoHelper.isBiometricAvailable(context)
        ) {
            uiState.update { it.copy(snackbarMessage = "请先设置隐私 PIN 或启用生物识别后再锁定") }
            return
        }
        sessionGuard.invalidateOnLock()
        onLock()
        syncDelegate.cancelPending()
        if (activeDirtyDraft == null || activeDirtyDraft.isEffectivelyBlank()) {
            repo.lockVault()
            uiState.update { it.locked() }
            return
        }
        uiState.update { it.locked().copy(finishingLock = true) }
        scope.launch {
            try {
                repo.mutationMutex.withLock {
                    if (repo.isLocked()) return@withLock
                    val current = repo.loadNotes().toMutableList()
                    val idx = current.indexOfFirst { it.id == activeDirtyDraft.id }
                    if (idx >= 0) current[idx] = activeDirtyDraft else current.add(0, activeDirtyDraft)
                    repo.saveNotes(current)
                }
            } finally {
                repo.lockVault()
                uiState.update { it.copy(finishingLock = false) }
            }
        }
    }

    fun onStrongBiometricUnwrapped(rawKeyBytes: ByteArray) = repo.acceptUnwrappedStrongKey(rawKeyBytes)

    fun onBiometricKeyInvalidated(
        message: String = "检测到系统生物特征发生变更，强绑定密钥已失效，请通过已绑定的 PIN、同步密钥或 .ztbak 备份恢复"
    ) {
        sessionGuard.invalidateOnLock()
        onLock()
        syncDelegate.cancelPending()
        repo.lockVault()
        uiState.update {
            it.locked().copy(
                biometricKeyInvalidated = true,
                keyInvalidatedMessage = message
            )
        }
    }

    fun onUnlocked() {
        autoLockController.reset()
        val gen = sessionGuard.current()
        scope.launch {
            val loaded = repo.unlockAndLoadNotes { sessionGuard.current() == gen }
            if (sessionGuard.current() != gen) return@launch
            if (repo.isLocked()) {
                uiState.update { it.locked() }
                return@launch
            }
            uiState.update { syncDelegate.withSnapshotMeta(it.unlocked(loaded)) }
        }
    }

    suspend fun verifyPin(pinChars: CharArray): Boolean = withContext(Dispatchers.Default) {
        val prefs = repo.preferences
        if (!prefs.verifyPrivacyPinWithLimiter(pinChars)) return@withContext false
        if (prefs.isStrongBiometricEnabled()) {
            val unwrapped = prefs.tryUnwrapStrongDekWithPin(pinChars) ?: return@withContext false
            try {
                repo.acceptUnwrappedStrongKey(unwrapped)
            } finally {
                Arrays.fill(unwrapped, 0.toByte())
            }
        }
        true
    }

    suspend fun verifyPinForRecovery(pinChars: CharArray): RecoveryPinOutcome = withContext(Dispatchers.Default) {
        val prefs = repo.preferences
        if (!prefs.verifyPrivacyPinWithLimiter(pinChars)) {
            return@withContext RecoveryPinOutcome.INVALID_PIN
        }
        if (!prefs.isStrongBiometricEnabled()) {
            return@withContext RecoveryPinOutcome.UNLOCKED_DIRECTLY
        }
        val unwrapped = prefs.tryUnwrapStrongDekWithPin(pinChars)
        if (unwrapped != null) {
            try {
                repo.acceptUnwrappedStrongKey(unwrapped)
            } finally {
                Arrays.fill(unwrapped, 0.toByte())
            }
            RecoveryPinOutcome.UNLOCKED_DIRECTLY
        } else {
            RecoveryPinOutcome.OPEN_RESTRICTED_RECOVERY
        }
    }

    suspend fun recoverLockedFromZtbak(rawText: String, backupKeyChars: CharArray): Result<Int> {
        val result = syncCoordinator.recoverLockedWithZtbak(rawText, backupKeyChars)
        result.onSuccess { recovered ->
            sessionGuard.invalidateOnLock()
            autoLockController.reset()
            uiState.update {
                syncDelegate.withSnapshotMeta(
                    it.unlocked(recovered).copy(
                        strongBiometricEnabled = false,
                        snackbarMessage = "已通过 .ztbak 备份恢复 ${recovered.size} 篇记事并解除锁定"
                    )
                )
            }
        }
        return result.map { it.size }
    }

    suspend fun recoverLockedFromCloud(syncKeyChars: CharArray): Result<Int> {
        val result = syncCoordinator.recoverLockedFromCloudWithKey(syncKeyChars)
        result.onSuccess { recovered ->
            sessionGuard.invalidateOnLock()
            autoLockController.reset()
            uiState.update {
                syncDelegate.withSnapshotMeta(
                    it.unlocked(recovered).copy(
                        strongBiometricEnabled = false,
                        snackbarMessage = "已通过云端快照恢复 ${recovered.size} 篇记事并解除锁定"
                    )
                )
            }
        }
        return result.map { it.size }
    }

    suspend fun saveNewPin(pinChars: CharArray): Boolean = withContext(Dispatchers.IO) {
        val saved = repo.savePinAndSyncStrongBackup(pinChars)
        if (saved) uiState.update { it.copy(hasPinConfigured = true) }
        saved
    }

    suspend fun clearPin(): Boolean = withContext(Dispatchers.IO) {
        repo.clearPrivacyPin()
        uiState.update { it.copy(hasPinConfigured = false) }
        true
    }

    fun notifyPinConfigured() {
        uiState.update { it.copy(hasPinConfigured = repo.hasCustomPrivacyPin()) }
    }

    fun setThemeMode(mode: ZeroTrustThemeMode) {
        repo.setThemeMode(mode)
        uiState.update { it.copy(themeMode = mode) }
    }

    fun setStartupLockEnabled(enabled: Boolean) {
        repo.setAppStartupLockEnabled(enabled)
        uiState.update { it.copy(startupLockEnabled = repo.isAppStartupLockEnabled()) }
    }

    fun setLockTimeoutOption(option: LockTimeoutOption) {
        repo.setLockTimeoutOption(option)
        autoLockController.timeoutOption = option
        uiState.update { it.copy(lockTimeoutOption = option) }
    }

    fun enableStrongBiometric(wrappedFrame: ByteArray, pinForBackup: CharArray? = null) {
        val pinCopy = pinForBackup?.clone()
        val gen = sessionGuard.current()
        scope.launch {
            try {
                val ok = repo.enableStrongBiometricVault(wrappedFrame, pinCopy)
                if (!sessionGuard.isActive(gen, repo::isLocked)) return@launch
                uiState.update {
                    it.copy(
                        strongBiometricEnabled = ok,
                        startupLockEnabled = if (ok) true else it.startupLockEnabled
                    )
                }
            } finally {
                pinCopy?.let { Arrays.fill(it, '\u0000') }
                pinForBackup?.let { Arrays.fill(it, '\u0000') }
            }
        }
    }

    fun disableStrongBiometric() {
        val gen = sessionGuard.current()
        scope.launch {
            repo.disableStrongBiometricVault()
            if (!sessionGuard.isActive(gen, repo::isLocked)) return@launch
            uiState.update { it.copy(strongBiometricEnabled = false) }
        }
    }

    fun restorePreOpSnapshot() {
        val gen = sessionGuard.current()
        scope.launch {
            if (!sessionGuard.isActive(gen, repo::isLocked)) return@launch
            repo.restorePreOpSnapshot().fold(
                onSuccess = { count ->
                    val latest = repo.loadNotes()
                    if (!sessionGuard.isActive(gen, repo::isLocked)) return@launch
                    uiState.update {
                        syncDelegate.withSnapshotMeta(it.copy(notes = latest, snackbarMessage = "已从操作前快照恢复 $count 篇记事"))
                    }
                },
                onFailure = { err ->
                    if (!sessionGuard.isActive(gen, repo::isLocked)) return@launch
                    uiState.update { it.copy(snackbarMessage = "恢复快照失败: ${err.message}") }
                }
            )
        }
    }

    fun clearVaultErrorAndReset() {
        val gen = sessionGuard.current()
        scope.launch {
            repo.clearVaultErrorAndReset()
            val latest = repo.loadNotes()
            if (!sessionGuard.isActive(gen, repo::isLocked)) return@launch
            uiState.update {
                syncDelegate.withSnapshotMeta(
                    it.copy(
                        notes = latest,
                        strongBiometricEnabled = repo.preferences.isStrongBiometricEnabled(),
                        biometricKeyInvalidated = false,
                        keyInvalidatedMessage = null,
                        snackbarMessage = "金库异常状态已重置"
                    )
                )
            }
        }
    }
}
