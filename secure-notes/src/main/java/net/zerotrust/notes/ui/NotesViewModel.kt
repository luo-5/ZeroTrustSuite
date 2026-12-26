package net.zerotrust.notes.ui

import android.app.Application
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock
import net.zerotrust.crypto.LockTimeoutOption
import net.zerotrust.crypto.MonotonicAutoLockController
import net.zerotrust.notes.ChecklistItem
import net.zerotrust.notes.KeepDrawerSection
import net.zerotrust.notes.NoteSortOrder
import net.zerotrust.notes.NotesBackupKeyManager
import net.zerotrust.notes.NotesVaultRepository
import net.zerotrust.notes.SecureNote
import net.zerotrust.notes.isExpired
import net.zerotrust.notes.sync.DeletedNotesRecoverySession
import net.zerotrust.notes.sync.NotesSyncCoordinator
import net.zerotrust.sync.RelayApiClient
import net.zerotrust.ui.lock.RecoveryPinOutcome
import net.zerotrust.ui.theme.ZeroTrustThemeMode
import java.util.UUID

class NotesViewModel(application: Application) : AndroidViewModel(application) {

    val repo = NotesVaultRepository(application)
    val backupKeyManager = NotesBackupKeyManager(application)
    val syncCoordinator = NotesSyncCoordinator(application, repo, backupKeyManager)
    val exportImport = NotesExportImportCoordinator(application, repo, backupKeyManager, ::sessionCheck)
    private val sessionGuard = NotesSessionGuard()
    private val autoLockController: MonotonicAutoLockController = repo.preferences.createAutoLockController()

    private val _uiState = MutableStateFlow(buildInitialState())
    val uiState: StateFlow<NotesUiState> = _uiState.asStateFlow()

    internal fun sessionCheck(): () -> Boolean {
        val gen = sessionGuard.current()
        return { !uiState.value.isLocked && sessionGuard.isActive(gen, repo::isLocked) }
    }

    val emergencyKit = net.zerotrust.ui.sync.EmergencyKitExport(
        application.contentResolver, viewModelScope, syncCoordinator.getSyncKeyStore(), syncCoordinator.relayProfiles
    ) { !repo.isLocked() && !uiState.value.isLocked && uiState.value.route == NotesRoute.SyncCenter }

    private val syncDelegate = NotesSyncDelegate(
        context = application,
        scope = viewModelScope,
        repo = repo,
        syncCoordinator = syncCoordinator,
        uiState = _uiState,
        sessionGuard = sessionGuard
    )

    private val securityDelegate = NotesSecurityDelegate(
        context = application,
        scope = viewModelScope,
        repo = repo,
        syncCoordinator = syncCoordinator,
        autoLockController = autoLockController,
        sessionGuard = sessionGuard,
        syncDelegate = syncDelegate,
        onLock = {
            syncDelegate.autoSync.sessionReady(false)
            net.zerotrust.crypto.SecureClipboard.clearOnLock(getApplication())
            activeDirtyDraft = null
            clearPendingExportStates()
        },
        uiState = _uiState
    )

    @Volatile
    private var activeDirtyDraft: SecureNote? = null
        set(value) {
            field = value
            expiry.trackDraft(value)
        }
    internal val pendingDocuments = NotesPendingExportBuffer()
    private val expiry: NotesExpiryMonitor = NotesExpiryMonitor(viewModelScope, repo, _uiState, sessionGuard) { ids ->
        if (activeDirtyDraft?.id in ids) activeDirtyDraft = null
        pendingDocuments.discardExpired(ids)
        net.zerotrust.crypto.SecureClipboard.clearOnLock(getApplication())
    }

    internal fun launchDocumentPicker(launch: () -> Unit) {
        val active = !uiState.value.isLocked && !repo.isLocked()
        if (!pendingDocuments.launchPicker(active, launch) && active) postMessage("无法打开文件选择器，请检查系统设置")
    }

    fun clearPendingExportStates() {
        emergencyKit.clear()
        pendingDocuments.clearAll()
    }

    override fun onCleared() {
        syncDelegate.autoSync.close()
        emergencyKit.clear()
        pendingDocuments.clearAll()
        activeDirtyDraft = null
        sessionGuard.invalidateOnLock()
        syncDelegate.cancelPending()
        repo.lockVault()
        net.zerotrust.crypto.SecureClipboard.clearOnLock(getApplication())
        _uiState.update { it.locked() }
        super.onCleared()
    }

    init {
        viewModelScope.launch {
            repo.vaultErrorFlow.collect { err -> _uiState.update { it.copy(vaultError = err) } }
        }
        if (!_uiState.value.isLocked) onUnlocked()
    }

    private fun buildInitialState(): NotesUiState {
        val prefs = repo.preferences
        val startLocked = prefs.shouldStartLocked()
        return NotesUiState(
            isInitialized = startLocked,
            isLocked = startLocked,
            customLabels = if (startLocked) emptyList() else prefs.getCustomLabels(),
            isGridView = prefs.isGridView(),
            themeMode = prefs.getThemeMode(),
            startupLockEnabled = prefs.isAppStartupLockEnabled(),
            lockTimeoutOption = prefs.getLockTimeoutOption(),
            strongBiometricEnabled = prefs.isStrongBiometricEnabled(),
            hasPinConfigured = prefs.hasCustomPrivacyPin(),
            canUndoLastSync = repo.hasPreOpSnapshot(),
            preOpSnapshotTimestampMs = repo.getPreOpSnapshotTimestamp(),
            serverUrl = syncCoordinator.getServerUrl(),
            lastSyncTimeMs = prefs.getLastCloudSyncMs(),
            highWaterSeq = if (startLocked) 0L else syncCoordinator.getHighWaterSeq(),
            hasRelayAdmissionKey = syncCoordinator.hasRelayAdmissionKey()
        )
    }

    fun navigateTo(route: NotesRoute) {
        _uiState.update { it.navigateTo(route) }
        if (route == NotesRoute.VersionPicker) syncDelegate.refreshRemoteVersions()
    }

    fun openSheet(sheet: NotesSheet) = _uiState.update { it.openSheet(sheet) }
    fun dismissSheet() = _uiState.update { it.dismissSheet() }
    fun postMessage(message: String) = _uiState.update { it.copy(snackbarMessage = message) }
    fun consumeSnackbar() = _uiState.update { it.copy(snackbarMessage = null) }

    fun updateSearchQuery(query: String) = _uiState.update { it.copy(searchQuery = query) }
    fun selectSection(section: KeepDrawerSection, label: String? = null) = _uiState.update {
        it.copy(currentSection = section, selectedLabelFilter = label, selectedNoteIds = emptySet())
    }
    fun selectColorFilter(colorKey: String?) = _uiState.update { it.copy(selectedColorFilter = colorKey) }
    fun toggleColorFilterBar() = _uiState.update { it.copy(showColorFilterBar = !it.showColorFilterBar) }
    fun resetFiltersToAllNotes() = _uiState.update {
        it.copy(
            currentSection = KeepDrawerSection.NOTES,
            selectedLabelFilter = null,
            selectedColorFilter = null,
            showColorFilterBar = false
        )
    }

    fun toggleGridView() {
        val next = !_uiState.value.isGridView
        repo.setGridView(next)
        _uiState.update { it.copy(isGridView = next) }
    }

    fun cycleSortOrder() {
        val next = when (_uiState.value.sortOrder) {
            NoteSortOrder.UPDATED_DESC -> NoteSortOrder.CREATED_DESC
            NoteSortOrder.CREATED_DESC -> NoteSortOrder.TITLE_ASC
            NoteSortOrder.TITLE_ASC -> NoteSortOrder.UPDATED_DESC
        }
        _uiState.update { it.copy(sortOrder = next, snackbarMessage = "已切换为：${next.label}") }
    }

    fun toggleNoteSelection(noteId: String) = _uiState.update { state ->
        val next = if (noteId in state.selectedNoteIds) state.selectedNoteIds - noteId else state.selectedNoteIds + noteId
        state.copy(selectedNoteIds = next)
    }

    fun clearSelection() = _uiState.update { it.copy(selectedNoteIds = emptySet()) }
    fun unlockNoteInSession(noteId: String) = _uiState.update {
        it.copy(sessionUnlockedNoteIds = it.sessionUnlockedNoteIds + noteId)
    }

    fun openNoteInEditor(note: SecureNote) {
        if (note.isExpired() || note.id in repo.getExpiredNoteIds() || repo.isLocked()) return
        if (net.zerotrust.notes.NotePrivacyPolicy.isNoteLockedHidden(note, uiState.value.sessionUnlockedNoteIds)) return
        activeDirtyDraft = null
        _uiState.update {
            it.copy(route = NotesRoute.Editor(initialNote = note, isNewNote = false), activeSheet = NotesSheet.None)
        }
    }

    fun createNewNote(
        isChecklist: Boolean,
        isLocked: Boolean,
        templateTitle: String = "",
        templateBody: String = "",
        colorKey: String = "DEFAULT",
        initialTag: String? = null
    ) {
        val draft = SecureNote(
            title = templateTitle,
            content = templateBody,
            colorKey = colorKey,
            isChecklist = isChecklist,
            checklistItems = if (isChecklist) listOf(ChecklistItem(text = "", isChecked = false)) else emptyList(),
            isLocked = isLocked,
            tags = if (initialTag != null) listOf(initialTag) else emptyList()
        )
        activeDirtyDraft = if (draft.isEffectivelyBlank()) null else draft
        _uiState.update { state ->
            state.copy(
                sessionUnlockedNoteIds = if (isLocked) state.sessionUnlockedNoteIds + draft.id else state.sessionUnlockedNoteIds,
                route = NotesRoute.Editor(initialNote = draft, isNewNote = true),
                activeSheet = NotesSheet.None
            )
        }
    }

    fun updateDirtyEditorDraft(draft: SecureNote?) {
        if (draft != null && (uiState.value.route as? NotesRoute.Editor)?.initialNote?.id != draft.id) return
        activeDirtyDraft = draft
    }

    fun commitEditorChanges(
        snapshot: SecureNote,
        hasUnsavedChanges: Boolean,
        closeEditor: Boolean,
        isNewNote: Boolean = false,
        onResult: (String?) -> Unit = {}
    ) {
        if (!hasUnsavedChanges) {
            if (closeEditor) {
                activeDirtyDraft = null
                _uiState.update { it.copy(route = NotesRoute.Board, activeSheet = NotesSheet.None) }
            }
            onResult(null)
            return
        }
        val gen = sessionGuard.current()
        viewModelScope.launch {
            val saved = repo.mutationMutex.withLock {
                if (!sessionGuard.isActive(gen, repo::isLocked)) return@withLock null
                repo.writeEditorSnapshot(snapshot)
            } ?: return@launch
            if (!sessionGuard.isActive(gen, repo::isLocked)) return@launch
            if (saved.error != null) {
                onResult(saved.error)
                return@launch
            }
            if (closeEditor) activeDirtyDraft = null
            _uiState.update { state ->
                val editor = state.route as? NotesRoute.Editor
                val route = when {
                    editor?.initialNote?.id != snapshot.id -> state.route
                    closeEditor -> NotesRoute.Board
                    else -> editor.copy(initialNote = snapshot)
                }
                val message = if (closeEditor && isNewNote && snapshot.isEffectivelyBlank()) "已丢弃空记事" else state.snackbarMessage
                state.copy(notes = saved.notes, route = route, snackbarMessage = message)
            }
            onResult(null)
        }
    }

    fun moveToTrash(target: SecureNote) {
        activeDirtyDraft = null
        _uiState.update { it.copy(route = NotesRoute.Board, activeSheet = NotesSheet.None) }
        mutateNotes("已移入回收站") { current ->
            val now = System.currentTimeMillis()
            val trashed = target.copy(isTrashed = true, trashedAt = now, isPinned = false, updatedAt = now)
            if (target.isEffectivelyBlank()) current else listOf(trashed) + current.filterNot { it.id == target.id }
        }
    }

    fun duplicateNote(source: SecureNote) {
        if (source.isExpired() || source.id in repo.getExpiredNoteIds()) return
        val duplicated = source.copy(
            id = UUID.randomUUID().toString(),
            title = if (source.title.isBlank()) "记事副本" else "${source.title} (副本)",
            createdAt = System.currentTimeMillis(),
            updatedAt = System.currentTimeMillis()
        )
        mutateNotes("已创建便签副本") { current -> listOf(duplicated) + current }
    }

    fun mutateNotes(feedback: String? = null, transform: (List<SecureNote>) -> List<SecureNote>) {
        updateNotes(feedback) { current -> transform(current) to emptySet() }
    }

    fun permanentlyDeleteNotes(targetIds: Set<String>) = deleteFromTrash(targetIds)

    fun emptyTrash() = deleteFromTrash(null)

    private fun deleteFromTrash(ids: Set<String>?) {
        updateNotes(if (ids == null) "回收站已清空" else "已彻底删除所选便签", dismiss = true) { current ->
            val (removed, kept) = current.partition { it.isTrashed && (ids == null || it.id in ids) }
            kept to removed.mapTo(mutableSetOf()) { it.id }
        }
    }

    private fun updateNotes(
        feedback: String?,
        dismiss: Boolean = false,
        transform: (List<SecureNote>) -> Pair<List<SecureNote>, Set<String>>
    ) {
        val gen = sessionGuard.current()
        viewModelScope.launch {
            val updated = repo.mutationMutex.withLock {
                if (!sessionGuard.isActive(gen, repo::isLocked)) return@withLock null
                val (next, removed) = transform(repo.loadNotes())
                repo.writeNotes(next, removed)
            } ?: return@launch
            if (!sessionGuard.isActive(gen, repo::isLocked)) return@launch
            _uiState.update {
                it.copy(
                    notes = updated.notes,
                    selectedNoteIds = emptySet(),
                    activeSheet = if (dismiss) NotesSheet.None else it.activeSheet,
                    snackbarMessage = updated.error ?: feedback ?: it.snackbarMessage
                )
            }
        }
    }

    fun addCustomLabel(label: String): List<String> {
        val next = repo.addCustomLabel(label)
        _uiState.update { it.copy(customLabels = next) }
        return next
    }

    fun onAppBackgrounded(isChangingConfigurations: Boolean) {
        expiry.foreground(false)
        syncDelegate.autoSync.foreground(false)
        securityDelegate.onAppBackgrounded(isChangingConfigurations, activeDirtyDraft) { dirty ->
            commitEditorChanges(dirty, hasUnsavedChanges = true, closeEditor = false)
        }
    }

    fun onAppForegrounded(isChangingConfigurations: Boolean) {
        securityDelegate.onAppForegrounded(isChangingConfigurations, activeDirtyDraft)
        expiry.foreground(true)
        syncDelegate.autoSync.foreground(true)
    }

    fun lockVaultNow(isManualTrigger: Boolean = false) {
        securityDelegate.lockVaultNow(
            activeDirtyDraft = activeDirtyDraft,
            isManualTrigger = isManualTrigger
        )
    }
    fun onStrongBiometricUnwrapped(rawKeyBytes: ByteArray) = securityDelegate.onStrongBiometricUnwrapped(rawKeyBytes)
    fun onBiometricKeyInvalidated() = securityDelegate.onBiometricKeyInvalidated()
    fun onUnlocked() = securityDelegate.onUnlocked()
    suspend fun verifyPin(pinChars: CharArray): Boolean = securityDelegate.verifyPin(pinChars)
    suspend fun verifyPinForRecovery(pinChars: CharArray): RecoveryPinOutcome =
        securityDelegate.verifyPinForRecovery(pinChars)
    suspend fun recoverLockedFromZtbak(rawText: String, backupKeyChars: CharArray): Result<Int> =
        securityDelegate.recoverLockedFromZtbak(rawText, backupKeyChars)
    suspend fun recoverLockedFromCloud(syncKeyChars: CharArray): Result<Int> =
        securityDelegate.recoverLockedFromCloud(syncKeyChars)
    suspend fun saveNewPin(pinChars: CharArray): Boolean = securityDelegate.saveNewPin(pinChars)
    suspend fun clearPin(): Boolean = securityDelegate.clearPin()
    fun notifyPinConfigured() = securityDelegate.notifyPinConfigured()
    fun setThemeMode(mode: ZeroTrustThemeMode) = securityDelegate.setThemeMode(mode)
    fun setStartupLockEnabled(enabled: Boolean) = securityDelegate.setStartupLockEnabled(enabled)
    fun setLockTimeoutOption(option: LockTimeoutOption) = securityDelegate.setLockTimeoutOption(option)
    fun enableStrongBiometric(wrappedFrame: ByteArray, pinForBackup: CharArray? = null) =
        securityDelegate.enableStrongBiometric(wrappedFrame, pinForBackup)
    fun disableStrongBiometric() = securityDelegate.disableStrongBiometric()
    fun restorePreOpSnapshot() = securityDelegate.restorePreOpSnapshot()
    fun clearVaultErrorAndReset() = securityDelegate.clearVaultErrorAndReset()

    fun importBackupUri(uri: Uri?) {
        if (!pendingDocuments.consumeImportRequest() || uri == null || uiState.value.isLocked) return
        val active = sessionCheck()
        viewModelScope.launch {
            exportImport.readUtf8FromUri(uri).fold(
                onSuccess = { raw -> if (active()) syncDelegate.importEncryptedText(raw) },
                onFailure = { if (active()) postMessage("无法读取备份，请检查文件格式和 16 MiB 上限") }
            )
        }
    }

    fun syncNow() = syncDelegate.syncNow()
    fun compareVersion(version: RelayApiClient.RemoteVersionMeta, historical: Boolean) =
        syncDelegate.compareVersion(version, historical)
    fun closePreview() = _uiState.update { it.copy(versionPreview = null) }
    fun restorePreview(reviewed: net.zerotrust.notes.sync.NotesVersionPreview) =
        syncDelegate.pullSelectedVersions(listOf(reviewed.version), reviewed.historical, reviewed)

    fun refreshRemoteVersions() = syncDelegate.refreshRemoteVersions()
    fun pullSelectedVersions(selected: List<RelayApiClient.RemoteVersionMeta>, allowHistoricalRestore: Boolean) =
        syncDelegate.pullSelectedVersions(selected, allowHistoricalRestore)
    fun applyDeletedNotesRecovery(session: DeletedNotesRecoverySession, restoreIds: Set<String>) =
        syncDelegate.applyDeletedNotesRecovery(session, restoreIds)
    fun submitImportPassphrase(rawEnvelopeText: String, passphraseChars: CharArray) =
        syncDelegate.submitImportPassphrase(rawEnvelopeText, passphraseChars)
    fun undoLastSync() = syncDelegate.undoLastSync()
    fun setAutoSync(policy: net.zerotrust.sync.AutoSyncPolicy) = syncDelegate.autoSync.setPolicy(policy)
    fun notifySyncKeyChanged() {
        emergencyKit.clear()
        syncDelegate.notifySyncKeyChanged()
    }
}
