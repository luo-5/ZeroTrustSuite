package net.zerotrust.authenticator.ui

import java.io.InputStream
import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import net.zerotrust.sync.AutoSyncResult
import net.zerotrust.sync.sessionAutoSync
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import net.zerotrust.authenticator.migration.MigrationDocument
import net.zerotrust.authenticator.migration.TokenMigration
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import net.zerotrust.sync.SyncOperation
import net.zerotrust.authenticator.AccountStorage
import net.zerotrust.authenticator.TotpAccount
import net.zerotrust.authenticator.sync.AuthSyncCoordinator
import net.zerotrust.sync.RelayApiClient
import net.zerotrust.sync.VersionedBlindRelaySync

internal class AuthViewModelSyncDelegate(
    context: Context,
    private val scope: CoroutineScope,
    private val storage: AccountStorage,
    private val syncCoordinator: AuthSyncCoordinator,
    private val uiState: MutableStateFlow<AuthUiState>,
    private val sessionGuard: VaultSessionGuard
) {
    val transfers = AuthTransferBuffer()
    private val operation = SyncOperation(scope) {
        val message = "操作未完成，请检查金库、密钥和本地存储后重试"
        uiState.update { it.withSyncBusy(false, message, isError = true).copy(snackbarMessage = message) }
    }

    val autoSync = sessionAutoSync(
        context, scope,
        ready = uiState.map { state ->
            state.isInitialized && !state.isLocked && state.vaultError == null && state.activeSheet == AuthSheet.None &&
                (state.route == AuthRoute.Home || state.route == AuthRoute.Trash || state.route == AuthRoute.SyncCenter)
        },
        unlocked = { !uiState.value.isLocked && storage.hasUnlockedVault() },
        attempt = ::syncQuietly
    )

    init {
        storage.observeMutations(autoSync::markLocalChange)
        scope.launch { autoSync.status.collect { value -> uiState.update { it.copy(autoSync = value) } } }
    }

    private fun classify(outcome: AuthSyncCoordinator.SyncActionOutcome): AutoSyncResult = when (outcome) {
        is AuthSyncCoordinator.SyncActionOutcome.Completed ->
            if (outcome.uploadFailed) AutoSyncResult.UPLOAD_FAILED else AutoSyncResult.SYNCED
        is AuthSyncCoordinator.SyncActionOutcome.Failure -> AutoSyncResult.FAILED
        else -> AutoSyncResult.REVIEW
    }

    private suspend fun syncQuietly(): AutoSyncResult = operation.runAutomatic {
        if (uiState.value.isSyncing) return@runAutomatic AutoSyncResult.BUSY
        val gen = sessionGuard.current()
        uiState.update { it.withSyncBusy(true, "正在自动同步…") }
        try {
            val outcome = syncCoordinator.syncNow()
            currentCoroutineContext().ensureActive()
            if (outcome is AuthSyncCoordinator.SyncActionOutcome.Completed && sessionGuard.isActive(gen, storage::isLocked)) {
                val accounts = storage.loadAccounts()
                if (sessionGuard.isActive(gen, storage::isLocked)) {
                    uiState.update { withSnapshotMeta(it.copy(accounts = accounts)) }
                }
            }
            classify(outcome)
        } finally {
            if (sessionGuard.isActive(gen, storage::isLocked)) {
                uiState.update { if (it.syncStatusMessage == "正在自动同步…") it.withSyncBusy(false, null) else it }
            }
        }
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
        hasRelayAdmissionKey = syncCoordinator.hasRelayAdmissionKey()
    )

    fun syncNow() {
        if (uiState.value.isSyncing || storage.isLocked()) return
        val gen = sessionGuard.current()
        operation.launch {
            uiState.update { it.withSyncBusy(true, "正在与零知识盲中继同步...") }
            val outcome = autoSync.manualSync(syncCoordinator::syncNow, ::classify)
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

    fun importAccounts(incoming: List<TotpAccount>) {
        if (storage.isLocked() || incoming.isEmpty()) return
        val gen = sessionGuard.current()
        operation.launch {
            uiState.update { it.withSyncBusy(true, "正在备份并导入账号…") }
            applyTokens(gen, incoming, 0)
        }
    }

    private suspend fun applyTokens(gen: Long, incoming: List<TotpAccount>, invalid: Int) {
        if (!sessionGuard.isActive(gen, storage::isLocked)) return
        val result = storage.importTokens(incoming)
        if (!sessionGuard.isActive(gen, storage::isLocked)) return
        val message = result.report(invalid)
        uiState.update {
            withSnapshotMeta(it.withSyncBusy(false, message).copy(
                accounts = result.accounts, pendingIntentAccounts = emptyList(),
                activeSheet = AuthSheet.None, route = AuthRoute.Home, snackbarMessage = message
            ))
        }
    }

    fun dismissMigration() {
        transfers.retainEncryptedImport(null)
        uiState.update { it.copy(migrationPasswordFor = null, migrationError = null) }
    }

    fun importDocument(open: (() -> InputStream?)? = null, password: CharArray? = null) {
        val gen = sessionGuard.current()
        if (storage.isLocked() || uiState.value.isSyncing) {
            password?.fill('\u0000')
            return
        }
        val started = operation.launch {
            var loaded: ByteArray? = null
            try {
                uiState.update { it.withSyncBusy(true, "正在离线读取文件…").copy(migrationError = null) }
                withContext(Dispatchers.IO) {
                    if (open == null) {
                        loaded = transfers.copyEncryptedImport()
                    } else {
                        open()?.use { stream ->
                            loaded = AuthTransferBuffer.readDocument(stream) {
                                ensureActive()
                                check(sessionGuard.isActive(gen, storage::isLocked))
                            }
                        }
                    }
                }
                val bytes = checkNotNull(loaded)
                val doc = withContext(Dispatchers.Default) { TokenMigration.decode(bytes, password) }
                if (!sessionGuard.isActive(gen, storage::isLocked)) return@launch
                when (doc) {
                    MigrationDocument.NativeBackup -> {
                        val outcome = syncCoordinator.importZtbakText(bytes.decodeToString())
                        if (sessionGuard.isActive(gen, storage::isLocked)) handleSyncOutcome(outcome)
                    }
                    is MigrationDocument.PasswordRequired -> {
                        transfers.retainEncryptedImport(bytes)
                        loaded = null
                        uiState.update { it.withSyncBusy(false, null).copy(migrationPasswordFor = doc.format) }
                    }
                    is MigrationDocument.Invalid -> {
                        if (password == null) handleSyncOutcome(AuthSyncCoordinator.SyncActionOutcome.Failure(doc.message))
                        else uiState.update { it.withSyncBusy(false, null).copy(migrationError = doc.message) }
                    }
                    is MigrationDocument.Parsed -> {
                        dismissMigration()
                        if (doc.accounts.isEmpty()) {
                            handleSyncOutcome(AuthSyncCoordinator.SyncActionOutcome.Failure(
                                "没有可导入的账号，${doc.invalid} 个无效或不支持"
                            ))
                        } else applyTokens(gen, doc.accounts, doc.invalid)
                    }
                }
            } finally {
                loaded?.fill(0)
                password?.fill('\u0000')
            }
        }
        if (!started) password?.fill('\u0000')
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
            val apply = suspend { syncCoordinator.applyResolvedMerge(session, toAdd, toUpdate, toRestore) }
            val outcome = if (session.pushMergedToCloudAfterApply) autoSync.manualSync(apply, ::classify) else apply()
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

    fun notifySyncKeyChanged() {
        resetSyncContext()
        autoSync.contextChanged()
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
