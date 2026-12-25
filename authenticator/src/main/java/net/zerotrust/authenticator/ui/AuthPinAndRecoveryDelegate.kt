package net.zerotrust.authenticator.ui

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.zerotrust.authenticator.AccountStorage
import net.zerotrust.authenticator.sync.AuthSyncCoordinator
import net.zerotrust.crypto.MonotonicAutoLockController
import net.zerotrust.ui.lock.RecoveryPinOutcome
import java.util.Arrays

internal class AuthPinAndRecoveryDelegate(
    private val scope: CoroutineScope,
    private val storage: AccountStorage,
    private val syncCoordinator: AuthSyncCoordinator,
    private val autoLockController: MonotonicAutoLockController,
    private val sessionGuard: VaultSessionGuard,
    private val syncDelegate: AuthViewModelSyncDelegate,
    private val uiState: MutableStateFlow<AuthUiState>
) {
    suspend fun verifyPin(pinChars: CharArray): Boolean = withContext(Dispatchers.Default) {
        val prefs = storage.securityPrefs
        if (!prefs.verifyPinWithLimiter(pinChars)) return@withContext false
        if (prefs.isStrongBiometricEnabled()) {
            val unwrapped = prefs.tryUnwrapStrongDekWithPin(pinChars) ?: return@withContext false
            try {
                storage.acceptUnwrappedStrongKey(unwrapped)
            } finally {
                Arrays.fill(unwrapped, 0.toByte())
            }
        }
        true
    }

    suspend fun verifyPinForRecovery(pinChars: CharArray): RecoveryPinOutcome = withContext(Dispatchers.Default) {
        val prefs = storage.securityPrefs
        if (!prefs.verifyPinHashForRecovery(pinChars)) {
            return@withContext RecoveryPinOutcome.INVALID_PIN
        }
        if (!prefs.isStrongBiometricEnabled()) {
            return@withContext RecoveryPinOutcome.UNLOCKED_DIRECTLY
        }
        val unwrapped = prefs.tryUnwrapStrongDekWithPin(pinChars)
        if (unwrapped != null) {
            try {
                storage.acceptUnwrappedStrongKey(unwrapped)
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
                        snackbarMessage = "已通过 .ztbak 备份恢复 ${recovered.size} 个账号并解除锁定"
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
                        snackbarMessage = "已通过云端快照恢复 ${recovered.size} 个账号并解除锁定"
                    )
                )
            }
        }
        return result.map { it.size }
    }

    suspend fun saveNewPin(pinChars: CharArray): Boolean = withContext(Dispatchers.IO) {
        val saved = storage.savePinAndSyncStrongBackup(pinChars)
        if (saved) uiState.update { it.copy(hasPinConfigured = true) }
        saved
    }

    suspend fun clearPin(): Boolean = withContext(Dispatchers.IO) {
        storage.securityPrefs.clearPin()
        uiState.update { it.copy(hasPinConfigured = false) }
        true
    }

    fun enableStrongBiometric(wrappedFrame: ByteArray, pinForBackup: CharArray?) {
        val gen = sessionGuard.current()
        val pinClone = pinForBackup?.clone()
        scope.launch {
            val ok = try {
                storage.enableStrongBiometricVault(wrappedFrame, pinClone)
            } finally {
                pinClone?.let { Arrays.fill(it, '\u0000') }
                pinForBackup?.let { Arrays.fill(it, '\u0000') }
            }
            if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
            uiState.update {
                it.copy(
                    strongBiometricEnabled = ok,
                    startupLockEnabled = if (ok) true else it.startupLockEnabled
                )
            }
        }
    }

    fun disableStrongBiometric() {
        val gen = sessionGuard.current()
        scope.launch {
            storage.disableStrongBiometricVault()
            if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
            uiState.update { it.copy(strongBiometricEnabled = false) }
        }
    }
}
