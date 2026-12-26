package net.zerotrust.notes.ui

import androidx.compose.runtime.Immutable
import net.zerotrust.crypto.LockTimeoutOption
import net.zerotrust.notes.KeepDrawerSection
import net.zerotrust.notes.NoteSortOrder
import net.zerotrust.notes.NotesCloudSyncManager
import net.zerotrust.notes.SecureNote
import net.zerotrust.notes.sync.DeletedNotesRecoverySession
import net.zerotrust.sync.RelayApiClient
import net.zerotrust.ui.theme.ZeroTrustThemeMode

/**
 * 记事本互斥主界面路由状态机
 */
sealed interface NotesRoute {
    data object Board : NotesRoute
    data class Editor(val initialNote: SecureNote, val isNewNote: Boolean) : NotesRoute
    data object SyncCenter : NotesRoute
    data object VersionPicker : NotesRoute
    data object NfcWizard : NotesRoute
    data object SecurityCenter : NotesRoute
}

/**
 * 记事本互斥弹窗 / 底部面板状态机
 */
sealed interface NotesSheet {
    data object None : NotesSheet
    data object BatchColorPicker : NotesSheet
    data object BatchLabelAssign : NotesSheet
    data object NewLabelDialog : NotesSheet
    data class ConfirmPermanentDelete(val targetIds: Set<String>) : NotesSheet
    data object ConfirmEmptyTrash : NotesSheet
    data class ImportPassphrase(
        val rawEnvelopeText: String,
        val isBusy: Boolean = false,
        val errorMessage: String? = null
    ) : NotesSheet
    data class DeletedNotesRecovery(
        val session: DeletedNotesRecoverySession
    ) : NotesSheet
    data class SingleNoteEncryptExport(val snapshot: SecureNote) : NotesSheet
}

@Immutable
data class NotesUiState(
    val isInitialized: Boolean = false,
    val finishingLock: Boolean = false,
    val isLocked: Boolean = false,
    val notes: List<SecureNote> = emptyList(),
    val sessionUnlockedNoteIds: Set<String> = emptySet(),
    val customLabels: List<String> = emptyList(),
    val isGridView: Boolean = true,
    val searchQuery: String = "",
    val currentSection: KeepDrawerSection = KeepDrawerSection.NOTES,
    val selectedLabelFilter: String? = null,
    val selectedColorFilter: String? = null,
    val showColorFilterBar: Boolean = false,
    val sortOrder: NoteSortOrder = NoteSortOrder.UPDATED_DESC,
    val selectedNoteIds: Set<String> = emptySet(),
    val themeMode: ZeroTrustThemeMode = ZeroTrustThemeMode.LIGHT,
    val startupLockEnabled: Boolean = false,
    val lockTimeoutOption: LockTimeoutOption = LockTimeoutOption.MINUTE_1,
    val strongBiometricEnabled: Boolean = false,
    val biometricKeyInvalidated: Boolean = false,
    val keyInvalidatedMessage: String? = null,
    val hasPinConfigured: Boolean = false,
    val route: NotesRoute = NotesRoute.Board,
    val activeSheet: NotesSheet = NotesSheet.None,
    val vaultError: String? = null,
    val canUndoLastSync: Boolean = false,
    val preOpSnapshotTimestampMs: Long? = null,
    val isSyncing: Boolean = false,
    val autoSync: net.zerotrust.sync.AutoSyncStatus = net.zerotrust.sync.AutoSyncStatus(),
    val syncStatusMessage: String? = null,
    val isSyncError: Boolean = false,
    val serverUrl: String = NotesCloudSyncManager.DEFAULT_SERVER_URL,
    val lastSyncTimeMs: Long = 0L,
    val highWaterSeq: Long = 0L,
    val hasRelayAdmissionKey: Boolean = false,
    val versionPreview: net.zerotrust.notes.sync.NotesVersionPreview? = null,
    val remoteVersions: List<RelayApiClient.RemoteVersionMeta> = emptyList(),
    val totalVersionsOnServer: Int = 0,
    val maxVersionsLimit: Int = 300,
    val snackbarMessage: String? = null
) {
    fun navigateTo(target: NotesRoute): NotesUiState = copy(
        route = target,
        versionPreview = null,
        activeSheet = NotesSheet.None
    )

    fun openSheet(sheet: NotesSheet): NotesUiState = copy(activeSheet = sheet)

    fun dismissSheet(): NotesUiState = copy(activeSheet = NotesSheet.None)

    fun locked(): NotesUiState = copy(
        isInitialized = true,
        isLocked = true,
        notes = emptyList(),
        customLabels = emptyList(),
        sessionUnlockedNoteIds = emptySet(),
        selectedNoteIds = emptySet(),
        selectedLabelFilter = null,
        selectedColorFilter = null,
        showColorFilterBar = false,
        searchQuery = "",
        route = NotesRoute.Board,
        activeSheet = NotesSheet.None,
        isSyncing = false,
        syncStatusMessage = null,
        isSyncError = false,
        remoteVersions = emptyList(),
        versionPreview = null,
        totalVersionsOnServer = 0,
        snackbarMessage = null,
        biometricKeyInvalidated = false,
        keyInvalidatedMessage = null
    )

    fun unlocked(loadedNotes: List<SecureNote>): NotesUiState = copy(
        isInitialized = true,
        isLocked = false,
        notes = loadedNotes,
        biometricKeyInvalidated = false,
        keyInvalidatedMessage = null
    )

    fun withSyncBusy(
        busy: Boolean,
        message: String? = syncStatusMessage,
        isError: Boolean = false
    ): NotesUiState = copy(
        isSyncing = busy,
        syncStatusMessage = message,
        isSyncError = isError
    )
}
