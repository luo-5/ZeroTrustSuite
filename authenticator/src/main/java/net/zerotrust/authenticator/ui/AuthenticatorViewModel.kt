package net.zerotrust.authenticator.ui

import android.app.Application
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.zerotrust.authenticator.AccountStorage
import net.zerotrust.authenticator.TotpAccount
import net.zerotrust.authenticator.sync.AuthSyncCoordinator
import net.zerotrust.crypto.BiometricCryptoHelper
import net.zerotrust.crypto.LockTimeoutOption
import net.zerotrust.crypto.MonotonicAutoLockController
import net.zerotrust.crypto.PinAttemptLimiter
import net.zerotrust.sync.RelayApiClient
import net.zerotrust.ui.lock.RecoveryPinOutcome
import net.zerotrust.ui.theme.ZeroTrustThemeMode
import java.util.Arrays

class AuthenticatorViewModel(application: Application) : AndroidViewModel(application) {

    val storage = AccountStorage(application)
    val syncCoordinator = AuthSyncCoordinator(application, storage)
    val pinAttemptLimiter: PinAttemptLimiter? = storage.securityPrefs.pinAttemptLimiter
    private val sessionGuard = VaultSessionGuard()
    private val autoLockController: MonotonicAutoLockController = storage.securityPrefs.createAutoLockController()
    private var tempRevealJob: Job? = null

    private val _uiState = MutableStateFlow(buildInitialState())
    val uiState: StateFlow<AuthUiState> = _uiState.asStateFlow()

    private val syncDelegate = AuthViewModelSyncDelegate(
        scope = viewModelScope,
        storage = storage,
        syncCoordinator = syncCoordinator,
        uiState = _uiState,
        sessionGuard = sessionGuard
    )

    private val securityDelegate = AuthPinAndRecoveryDelegate(
        scope = viewModelScope,
        storage = storage,
        syncCoordinator = syncCoordinator,
        autoLockController = autoLockController,
        sessionGuard = sessionGuard,
        syncDelegate = syncDelegate,
        uiState = _uiState
    )

    init {
        viewModelScope.launch {
            storage.vaultErrorFlow.collect { err -> _uiState.update { it.copy(vaultError = err) } }
        }
        if (!_uiState.value.isLocked) {
            val gen = sessionGuard.current()
            viewModelScope.launch {
                val loaded = storage.unlockAndLoadAccounts()
                if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
                _uiState.update { syncDelegate.withSnapshotMeta(it.unlocked(loaded)) }
            }
        }
    }

    private fun buildInitialState(): AuthUiState {
        val app = getApplication<Application>()
        val prefs = storage.securityPrefs
        val startLocked = prefs.shouldStartLocked(app)
        return AuthUiState(
            isInitialized = startLocked,
            isLocked = startLocked,
            isPrivacyMaskEnabled = prefs.isPrivacyMaskEnabled(),
            themeMode = prefs.getThemeMode(),
            startupLockEnabled = prefs.isStartupLockEnabled(),
            lockTimeoutOption = prefs.getLockTimeoutOption(),
            strongBiometricEnabled = prefs.isStrongBiometricEnabled(),
            hasPinConfigured = prefs.hasPinConfigured(),
            canUndoLastSync = storage.hasPreOpSnapshot(),
            preOpSnapshotTimestampMs = storage.getPreOpSnapshotTimestamp(),
            serverUrl = syncCoordinator.getServerUrl(),
            lastSyncTimeMs = prefs.getLastCloudSyncMs(),
            highWaterSeq = if (startLocked) 0L else syncCoordinator.getHighWaterSeq(),
            hasRelayAdmissionKey = prefs.hasRelayAdmissionKey()
        )
    }

    fun navigateTo(route: AuthRoute) {
        _uiState.update { it.navigateTo(route) }
        if (route == AuthRoute.VersionPicker) syncDelegate.refreshRemoteVersions()
    }

    fun openSheet(sheet: AuthSheet) = _uiState.update { it.openSheet(sheet) }
    fun dismissSheet() = _uiState.update { it.dismissSheet() }
    fun setSearchActive(active: Boolean) = _uiState.update { it.toggleSearch(active) }
    fun updateSearchQuery(query: String) = _uiState.update { it.copy(searchQuery = query) }
    fun consumeSnackbar() = _uiState.update { it.copy(snackbarMessage = null) }
    fun postMessage(message: String) = _uiState.update { it.copy(snackbarMessage = message) }

    fun togglePrivacyMask() {
        val next = !_uiState.value.isPrivacyMaskEnabled
        storage.securityPrefs.setPrivacyMaskEnabled(next)
        _uiState.update {
            it.copy(
                isPrivacyMaskEnabled = next,
                tempRevealedAccountId = if (next) it.tempRevealedAccountId else null,
                snackbarMessage = if (next) "已开启防窥遮罩，点击卡片复制并临时显示" else "已关闭防窥遮罩"
            )
        }
    }

    fun revealAccountTemporarily(accountId: String) {
        if (storage.isLocked()) return
        val gen = sessionGuard.current()
        tempRevealJob?.cancel()
        _uiState.update { it.copy(tempRevealedAccountId = accountId) }
        tempRevealJob = viewModelScope.launch {
            delay(5_000L)
            if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
            _uiState.update { state ->
                if (state.tempRevealedAccountId == accountId) state.copy(tempRevealedAccountId = null) else state
            }
        }
    }

    fun onAppBackgrounded(isChangingConfigurations: Boolean) {
        if (!_uiState.value.startupLockEnabled) return
        autoLockController.onBackgrounded(isChangingConfigurations)
        if (!isChangingConfigurations && autoLockController.timeoutOption == LockTimeoutOption.IMMEDIATE) {
            lockVaultNow()
        }
    }

    fun onAppForegrounded(isChangingConfigurations: Boolean) {
        if (!_uiState.value.startupLockEnabled) return
        autoLockController.onForegrounded(isChangingConfigurations) { lockVaultNow() }
    }

    @Volatile
    private var pendingExportPayload: String? = null

    fun setPendingExportPayload(payload: String?) {
        pendingExportPayload = payload
    }

    fun consumePendingExportPayload(): String? {
        val current = pendingExportPayload
        pendingExportPayload = null
        return current
    }

    override fun onCleared() {
        pendingExportPayload = null
        tempRevealJob?.cancel()
        super.onCleared()
    }

    fun lockVaultNow(isManualTrigger: Boolean = false) {
        val app = getApplication<Application>()
        val prefs = storage.securityPrefs
        if (isManualTrigger &&
            !prefs.hasPinConfigured() &&
            !prefs.isStrongBiometricEnabled() &&
            !BiometricCryptoHelper.isBiometricAvailable(app)
        ) {
            postMessage("请先设置隐私 PIN 或启用生物识别后再锁定")
            return
        }
        pendingExportPayload = null
        tempRevealJob?.cancel()
        sessionGuard.invalidateOnLock()
        storage.lockVault()
        _uiState.update { it.locked() }
    }

    fun onStrongBiometricUnwrapped(rawKeyBytes: ByteArray) = storage.acceptUnwrappedStrongKey(rawKeyBytes)

    fun onBiometricKeyInvalidated(
        message: String = "检测到系统生物特征发生变更，强绑定密钥已失效，请通过已绑定的 PIN、同步密钥或 .ztbak 备份恢复"
    ) {
        tempRevealJob?.cancel()
        sessionGuard.invalidateOnLock()
        storage.lockVault()
        _uiState.update {
            it.locked().copy(
                biometricKeyInvalidated = true,
                keyInvalidatedMessage = message
            )
        }
    }

    fun onUnlocked() {
        autoLockController.reset()
        val gen = sessionGuard.current()
        viewModelScope.launch {
            val loaded = storage.unlockAndLoadAccounts()
            if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
            _uiState.update { syncDelegate.withSnapshotMeta(it.unlocked(loaded)) }
        }
    }

    suspend fun verifyPin(pinChars: CharArray): Boolean = securityDelegate.verifyPin(pinChars)

    suspend fun verifyPinForRecovery(pinChars: CharArray): RecoveryPinOutcome =
        securityDelegate.verifyPinForRecovery(pinChars)

    suspend fun recoverLockedFromZtbak(rawText: String, backupKeyChars: CharArray): Result<Int> =
        securityDelegate.recoverLockedFromZtbak(rawText, backupKeyChars)

    suspend fun recoverLockedFromCloud(syncKeyChars: CharArray): Result<Int> =
        securityDelegate.recoverLockedFromCloud(syncKeyChars)

    suspend fun saveNewPin(pinChars: CharArray): Boolean = securityDelegate.saveNewPin(pinChars)

    suspend fun clearPin(): Boolean = securityDelegate.clearPin()

    fun setThemeMode(mode: ZeroTrustThemeMode) {
        storage.securityPrefs.setThemeMode(mode)
        _uiState.update { it.copy(themeMode = mode) }
    }

    fun setStartupLockEnabled(enabled: Boolean) {
        storage.securityPrefs.setStartupLockEnabled(enabled)
        _uiState.update {
            it.copy(startupLockEnabled = storage.securityPrefs.isStartupLockEnabled())
        }
    }

    fun setLockTimeoutOption(option: LockTimeoutOption) {
        storage.securityPrefs.setLockTimeoutOption(option)
        autoLockController.timeoutOption = option
        _uiState.update { it.copy(lockTimeoutOption = option) }
    }

    fun enableStrongBiometric(wrappedFrame: ByteArray, pinForBackup: CharArray? = null) =
        securityDelegate.enableStrongBiometric(wrappedFrame, pinForBackup)

    fun disableStrongBiometric() = securityDelegate.disableStrongBiometric()

    fun saveAccount(account: TotpAccount) {
        val gen = sessionGuard.current()
        viewModelScope.launch {
            if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
            val updated = storage.saveAccount(account)
            if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
            _uiState.update {
                it.copy(accounts = updated, activeSheet = AuthSheet.None, snackbarMessage = "已添加账号: ${account.issuer.ifBlank { account.name }}")
            }
        }
    }

    fun updateAccount(account: TotpAccount) {
        val gen = sessionGuard.current()
        viewModelScope.launch {
            if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
            val updated = storage.updateAccount(account)
            if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
            _uiState.update { it.copy(accounts = updated, activeSheet = AuthSheet.None, snackbarMessage = "已更新账号信息") }
        }
    }

    fun togglePin(account: TotpAccount) {
        val gen = sessionGuard.current()
        viewModelScope.launch {
            if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
            val updated = storage.updateAccount(account.copy(isPinned = !account.isPinned))
            if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
            _uiState.update { it.copy(accounts = updated, activeSheet = AuthSheet.None) }
        }
    }

    fun moveAccount(id: String, moveUp: Boolean) {
        val gen = sessionGuard.current()
        viewModelScope.launch {
            if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
            val updated = storage.moveAccount(id, moveUp)
            if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
            _uiState.update { it.copy(accounts = updated) }
        }
    }

    fun deleteAccount(id: String) {
        val gen = sessionGuard.current()
        viewModelScope.launch {
            if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
            val updated = storage.deleteAccount(id)
            if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
            _uiState.update { it.copy(accounts = updated, activeSheet = AuthSheet.None, snackbarMessage = "已删除账号") }
        }
    }

    fun incrementHotpCounter(id: String) {
        val gen = sessionGuard.current()
        viewModelScope.launch {
            if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
            val updated = storage.incrementHotpCounter(id)
            if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
            _uiState.update { it.copy(accounts = updated) }
        }
    }

    fun importQrAccounts(incoming: List<TotpAccount>) {
        val gen = sessionGuard.current()
        viewModelScope.launch {
            if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
            val (added, updated) = storage.importQrAccounts(incoming)
            val latest = storage.loadAccounts()
            if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
            val msg = if (incoming.size == 1) {
                val one = incoming[0]
                "${if (added > 0) "已添加" else "已更新"}: ${one.issuer.ifBlank { one.name }}"
            } else {
                "已批量导入 ${incoming.size} 个账号（新增 $added，更新 $updated）"
            }
            _uiState.update { it.copy(accounts = latest, route = AuthRoute.Home, snackbarMessage = msg) }
        }
    }

    fun enqueuePendingIntentImport(incoming: List<TotpAccount>) {
        if (incoming.isEmpty() || storage.isLocked()) return
        _uiState.update { state ->
            val merged = (state.pendingIntentAccounts + incoming).distinctBy {
                "${it.issuer}|${it.name}|${it.secretKey}|${it.otpType}"
            }
            state.copy(pendingIntentAccounts = merged)
        }
    }

    fun confirmPendingIntentImport() {
        val pending = _uiState.value.pendingIntentAccounts
        if (pending.isEmpty()) return
        val gen = sessionGuard.current()
        viewModelScope.launch {
            if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
            val (added, updated) = storage.importQrAccounts(pending)
            val latest = storage.loadAccounts()
            if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
            _uiState.update {
                it.copy(
                    accounts = latest,
                    pendingIntentAccounts = emptyList(),
                    snackbarMessage = "已确认导入 ${pending.size} 个账号（新增 $added，更新 $updated）"
                )
            }
        }
    }

    fun dismissPendingIntentImport() = _uiState.update { it.copy(pendingIntentAccounts = emptyList()) }

    fun restorePreOpSnapshot() {
        val gen = sessionGuard.current()
        viewModelScope.launch {
            if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
            storage.restorePreOpSnapshot().fold(
                onSuccess = { count ->
                    val latest = storage.loadAccounts()
                    if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
                    _uiState.update { syncDelegate.withSnapshotMeta(it.copy(accounts = latest, snackbarMessage = "已从操作前快照恢复 $count 个账号")) }
                },
                onFailure = { err ->
                    if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
                    _uiState.update { it.copy(snackbarMessage = "恢复快照失败: ${err.message}") }
                }
            )
        }
    }

    fun clearVaultErrorAndReset() {
        val gen = sessionGuard.current()
        viewModelScope.launch {
            storage.clearVaultErrorAndReset()
            val latest = storage.loadAccounts()
            if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
            _uiState.update {
                syncDelegate.withSnapshotMeta(
                    it.copy(
                        accounts = latest,
                        strongBiometricEnabled = storage.securityPrefs.isStrongBiometricEnabled(),
                        biometricKeyInvalidated = false,
                        keyInvalidatedMessage = null,
                        snackbarMessage = "金库异常状态已重置"
                    )
                )
            }
        }
    }

    fun syncNow() = syncDelegate.syncNow()
    fun refreshRemoteVersions() = syncDelegate.refreshRemoteVersions()
    fun pullSelectedVersions(selected: List<RelayApiClient.RemoteVersionMeta>, allowHistoricalRestore: Boolean) =
        syncDelegate.pullSelectedVersions(selected, allowHistoricalRestore)
    fun importZtbakText(rawText: String) = syncDelegate.importZtbakText(rawText)
    fun importNfcCompactAccounts(accounts: List<TotpAccount>) = syncDelegate.importNfcCompactAccounts(accounts)
    fun applyResolvedMergePlan(toAdd: List<TotpAccount>, toUpdate: List<TotpAccount>, toRestore: List<TotpAccount>) =
        syncDelegate.applyResolvedMergePlan(toAdd, toUpdate, toRestore)
    fun cancelConflictResolution() = _uiState.update { it.copy(pendingMergeSession = null, route = AuthRoute.Home) }
    fun undoLastSync() = syncDelegate.undoLastSync()
    fun saveServerUrl(url: String) = syncDelegate.saveServerUrl(url)
    fun resetDefaultServerUrl() = syncDelegate.resetDefaultServerUrl()
    fun saveRelayAdmissionKey(chars: CharArray?) = syncDelegate.saveRelayAdmissionKey(chars)
    fun notifySyncKeyChanged() = syncDelegate.notifySyncKeyChanged()
}
