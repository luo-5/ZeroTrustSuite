package net.zerotrust.authenticator.ui

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import net.zerotrust.sync.SyncOperation
import net.zerotrust.authenticator.AccountStorage
import net.zerotrust.authenticator.TotpAccount
import net.zerotrust.authenticator.sync.AuthSyncCoordinator
import net.zerotrust.sync.RelayApiClient
import net.zerotrust.sync.VersionedBlindRelaySync

internal class AuthViewModelSyncDelegate(
    private val scope: CoroutineScope,
    private val storage: AccountStorage,
    private val syncCoordinator: AuthSyncCoordinator,
    private val uiState: MutableStateFlow<AuthUiState>,
    private val sessionGuard: VaultSessionGuard
) {
    private val operation = SyncOperation(scope) {
        val message = "操作未完成，请检查金库、密钥和本地存储后重试"
        uiState.update { it.withSyncBusy(false, message, isError = true).copy(snackbarMessage = message) }
    }

    fun cancelPending() = operation.cancel()

    private fun resetSyncContext() {
        cancelPending()
        uiState.update {
            withSnapshotMeta(it.withSyncBusy(false, null).copy(
                remoteVersions = emptyList(), totalVersionsOnServer = 0,
                pendingMergeSession = null, route = if (it.route == AuthRoute.ConflictResolution) AuthRoute.Home else it.route
            ))
        }
    }

    fun withSnapshotMeta(state: AuthUiState): AuthUiState = state.copy(
        canUndoLastSync = storage.hasPreOpSnapshot(),
        preOpSnapshotTimestampMs = storage.getPreOpSnapshotTimestamp(),
        highWaterSeq = if (storage.isLocked()) 0L else syncCoordinator.getHighWaterSeq(),
        lastSyncTimeMs = storage.securityPrefs.getLastCloudSyncMs(),
        serverUrl = syncCoordinator.getServerUrl(),
        hasRelayAdmissionKey = storage.securityPrefs.hasRelayAdmissionKey()
    )

    fun syncNow() {
        if (uiState.value.isSyncing || storage.isLocked()) return
        val gen = sessionGuard.current()
        operation.launch {
            uiState.update { it.withSyncBusy(true, "正在与零知识盲中继同步...") }
            val outcome = syncCoordinator.syncNow()
            if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
            handleSyncOutcome(outcome)
        }
    }

    fun refreshRemoteVersions() {
        if (storage.isLocked()) return
        val gen = sessionGuard.current()
        operation.launch {
            uiState.update { it.withSyncBusy(true, "正在拉取云端版本列表...") }
            when (val res = syncCoordinator.fetchVersionList(limit = 20)) {
                is VersionedBlindRelaySync.VersionListResult.Success -> {
                    if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
                    uiState.update {
                        it.copy(
                            isSyncing = false,
                            syncStatusMessage = null,
                            isSyncError = false,
                            remoteVersions = res.versions,
                            totalVersionsOnServer = res.totalVersions,
                            maxVersionsLimit = res.maxVersions
                        )
                    }
                }
                is VersionedBlindRelaySync.VersionListResult.Failure -> {
                    if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
                    uiState.update { it.withSyncBusy(false, res.error, isError = true) }
                }
            }
        }
    }

    fun pullSelectedVersions(
        selected: List<RelayApiClient.RemoteVersionMeta>,
        allowHistoricalRestore: Boolean
    ) {
        if (uiState.value.isSyncing || storage.isLocked()) return
        val gen = sessionGuard.current()
        operation.launch {
            uiState.update { it.withSyncBusy(true, "正在下载并串行解密所选版本...") }
            val outcome = syncCoordinator.pullVersionsAndPlan(
                selectedVersions = selected,
                allowHistoricalRestore = allowHistoricalRestore,
                pushAfterAutoMerge = false,
                sourceLabel = "云端历史版本",
                onProgress = { cur, total, versionId ->
                    if (sessionGuard.isActive(gen, storage::isLocked)) {
                        uiState.update { it.withSyncBusy(true, "正在解密版本 [$cur / $total]: $versionId") }
                    }
                }
            )
            if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
            handleSyncOutcome(outcome)
        }
    }

    fun importZtbakText(rawText: String) {
        if (storage.isLocked()) return
        val gen = sessionGuard.current()
        operation.launch {
            uiState.update { it.withSyncBusy(true, "正在验证并解密备份文件...") }
            val outcome = syncCoordinator.importZtbakText(rawText)
            if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
            handleSyncOutcome(outcome)
        }
    }

    fun importNfcCompactAccounts(accounts: List<TotpAccount>) {
        if (storage.isLocked()) return
        val gen = sessionGuard.current()
        operation.launch {
            uiState.update { it.withSyncBusy(true, "正在比对合并 NFC 冷备账号...") }
            val outcome = syncCoordinator.importNfcCompactAccounts(accounts)
            if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
            handleSyncOutcome(outcome)
        }
    }

    fun applyResolvedMergePlan(
        toAdd: List<TotpAccount>,
        toUpdate: List<TotpAccount>,
        toRestore: List<TotpAccount>
    ) {
        if (storage.isLocked()) return
        val session = uiState.value.pendingMergeSession ?: return
        val gen = sessionGuard.current()
        operation.launch {
            uiState.update { it.withSyncBusy(true, "正在保存安全快照并合并...") }
            val outcome = syncCoordinator.applyResolvedMerge(session, toAdd, toUpdate, toRestore)
            if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
            handleSyncOutcome(outcome, returnToHome = true)
        }
    }

    fun undoLastSync() {
        if (storage.isLocked()) return
        val gen = sessionGuard.current()
        operation.launch {
            uiState.update { it.withSyncBusy(true, "正在从前置快照回滚...") }
            syncCoordinator.undoLastMerge().fold(
                onSuccess = { restored ->
                    if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
                    uiState.update {
                        withSnapshotMeta(
                            it.copy(
                                accounts = restored,
                                isSyncing = false,
                                syncStatusMessage = "已成功回滚至操作前快照",
                                isSyncError = false,
                                snackbarMessage = "已回滚上次同步/合并"
                            )
                        )
                    }
                },
                onFailure = { err ->
                    if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
                    uiState.update { it.withSyncBusy(false, "回滚失败: ${err.message}", isError = true) }
                }
            )
        }
    }

    fun saveServerUrl(url: String): Result<String> {
        val res = syncCoordinator.saveServerUrl(url)
        res.onSuccess { resetSyncContext() }
        return res
    }

    fun resetDefaultServerUrl(): String {
        val def = syncCoordinator.resetDefaultServerUrl()
        resetSyncContext()
        return def
    }

    fun saveRelayAdmissionKey(chars: CharArray?) {
        storage.securityPrefs.saveRelayAdmissionKey(chars)
        resetSyncContext()
    }

    fun notifySyncKeyChanged() {
        resetSyncContext()
    }

    private fun handleSyncOutcome(
        outcome: AuthSyncCoordinator.SyncActionOutcome,
        returnToHome: Boolean = false
    ) {
        when (outcome) {
            is AuthSyncCoordinator.SyncActionOutcome.Completed -> {
                uiState.update {
                    val targetRoute = if (returnToHome || it.route == AuthRoute.VersionPicker || it.route == AuthRoute.ConflictResolution) {
                        AuthRoute.Home
                    } else {
                        it.route
                    }
                    withSnapshotMeta(
                        it.copy(
                            accounts = outcome.accounts,
                            isSyncing = false,
                            syncStatusMessage = outcome.message,
                            isSyncError = false,
                            pendingMergeSession = null,
                            route = targetRoute,
                            snackbarMessage = outcome.message
                        )
                    )
                }
            }
            is AuthSyncCoordinator.SyncActionOutcome.RequiresConflictResolution -> {
                uiState.update {
                    withSnapshotMeta(
                        it.copy(
                            isSyncing = false,
                            syncStatusMessage = outcome.noticeMessage,
                            isSyncError = false,
                            pendingMergeSession = outcome.session,
                            route = AuthRoute.ConflictResolution,
                            activeSheet = AuthSheet.None
                        )
                    )
                }
            }
            is AuthSyncCoordinator.SyncActionOutcome.Failure -> {
                uiState.update {
                    it.withSyncBusy(false, outcome.message, isError = true)
                        .copy(snackbarMessage = outcome.message)
                }
            }
        }
    }
}
