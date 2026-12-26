package net.zerotrust.authenticator.ui

import androidx.compose.runtime.Immutable
import net.zerotrust.authenticator.CloudSyncManager
import net.zerotrust.authenticator.TotpAccount
import net.zerotrust.authenticator.sync.AuthSyncCoordinator
import net.zerotrust.crypto.LockTimeoutOption
import net.zerotrust.sync.RelayApiClient
import net.zerotrust.ui.theme.ZeroTrustThemeMode

/**
 * 主界面互斥路由状态机
 */
sealed interface AuthRoute {
    data object Home : AuthRoute
    data object Trash : AuthRoute
    data object SyncCenter : AuthRoute
    data object VersionPicker : AuthRoute
    data object NfcWizard : AuthRoute
    data object SecurityCenter : AuthRoute
    data object ConflictResolution : AuthRoute
    data object QrScanner : AuthRoute
}

/**
 * 首页互斥底部弹窗 / Sheet 状态机
 */
sealed interface AuthSheet {
    data object None : AuthSheet
    data object AddMethod : AuthSheet
    data class AccountActions(val accountId: String) : AuthSheet
    data class AddOrEdit(val editingAccount: TotpAccount? = null) : AuthSheet
    data class SingleQrExport(val account: TotpAccount) : AuthSheet
    data object MigrationQrExport : AuthSheet
}

@Immutable
data class AuthUiState(
    val isInitialized: Boolean = false,
    val isLocked: Boolean = false,
    val accounts: List<TotpAccount> = emptyList(),
    val searchQuery: String = "",
    val isSearchActive: Boolean = false,
    val isPrivacyMaskEnabled: Boolean = false,
    val tempRevealedAccountId: String? = null,
    val themeMode: ZeroTrustThemeMode = ZeroTrustThemeMode.SYSTEM,
    val startupLockEnabled: Boolean = false,
    val lockTimeoutOption: LockTimeoutOption = LockTimeoutOption.MINUTE_1,
    val strongBiometricEnabled: Boolean = false,
    val biometricKeyInvalidated: Boolean = false,
    val keyInvalidatedMessage: String? = null,
    val hasPinConfigured: Boolean = false,
    val route: AuthRoute = AuthRoute.Home,
    val activeSheet: AuthSheet = AuthSheet.None,
    val vaultError: String? = null,
    val canUndoLastSync: Boolean = false,
    val preOpSnapshotTimestampMs: Long? = null,
    val isSyncing: Boolean = false,
    val autoSync: net.zerotrust.sync.AutoSyncStatus = net.zerotrust.sync.AutoSyncStatus(),
    val syncStatusMessage: String? = null,
    val isSyncError: Boolean = false,
    val serverUrl: String = CloudSyncManager.DEFAULT_SERVER_URL,
    val lastSyncTimeMs: Long = 0L,
    val highWaterSeq: Long = 0L,
    val hasRelayAdmissionKey: Boolean = false,
    val remoteVersions: List<RelayApiClient.RemoteVersionMeta> = emptyList(),
    val totalVersionsOnServer: Int = 0,
    val maxVersionsLimit: Int = 300,
    val pendingMergeSession: AuthSyncCoordinator.PendingMergeSession? = null,
    val pendingIntentAccounts: List<TotpAccount> = emptyList(),
    val migrationPasswordFor: net.zerotrust.authenticator.migration.TokenFormat? = null,
    val migrationError: String? = null,
    val undoTrashId: String? = null,
    val snackbarMessage: String? = null
) {
    fun navigateTo(target: AuthRoute): AuthUiState = copy(
        route = target,
        activeSheet = AuthSheet.None
    )

    fun openSheet(sheet: AuthSheet): AuthUiState = copy(
        route = AuthRoute.Home,
        activeSheet = sheet
    )

    fun dismissSheet(): AuthUiState = copy(activeSheet = AuthSheet.None)

    fun locked(): AuthUiState = copy(
        isInitialized = true,
        isLocked = true,
        accounts = emptyList(),
        tempRevealedAccountId = null,
        searchQuery = "",
        isSearchActive = false,
        route = AuthRoute.Home,
        activeSheet = AuthSheet.None,
        pendingMergeSession = null,
        pendingIntentAccounts = emptyList(),
        migrationPasswordFor = null,
        migrationError = null,
        remoteVersions = emptyList(),
        isSyncing = false,
        syncStatusMessage = null,
        isSyncError = false,
        undoTrashId = null,
        snackbarMessage = null
    )

    fun unlocked(loadedAccounts: List<TotpAccount>): AuthUiState = copy(
        isInitialized = true,
        isLocked = false,
        biometricKeyInvalidated = false,
        keyInvalidatedMessage = null,
        accounts = loadedAccounts
    )

    fun toggleSearch(active: Boolean): AuthUiState = copy(
        isSearchActive = active,
        searchQuery = if (active) searchQuery else "",
        activeSheet = AuthSheet.None
    )

    fun withSyncBusy(busy: Boolean, message: String? = syncStatusMessage, isError: Boolean = false): AuthUiState = copy(
        isSyncing = busy,
        syncStatusMessage = message,
        isSyncError = isError
    )
}
