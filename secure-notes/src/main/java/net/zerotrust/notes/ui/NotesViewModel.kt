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
    val exportImport = NotesExportImportCoordinator(application, repo, backupKeyManager)
    private val sessionGuard = NotesSessionGuard()
    private val autoLockController: MonotonicAutoLockController = repo.preferences.createAutoLockController()

    private val _uiState = MutableStateFlow(buildInitialState())
    val uiState: StateFlow<NotesUiState> = _uiState.asStateFlow()

    private val syncDelegate = NotesSyncDelegate(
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
        uiState = _uiState
    )

    @Volatile
    private var activeDirtyDraft: SecureNote? = null
    private val pendingExports = NotesPendingExportBuffer()

    fun setPendingFullExportPayload(payload: String?) = pendingExports.setFullBackupPayload(payload)
    fun consumePendingFullExportPayload(): String? = pendingExports.consumeFullBackupPayload()
    fun setPendingMarkdownExportNote(note: SecureNote?) = pendingExports.setMarkdownExportNote(note)
    fun consumePendingMarkdownExportNote(): SecureNote? = pendingExports.consumeMarkdownExportNote()
    fun setPendingZtnoteExportTarget(note: SecureNote, passphraseChars: CharArray) =
        pendingExports.setZtnoteExportTarget(note, passphraseChars)
    fun consumePendingZtnoteExportTarget(): Pair<SecureNote, CharArray>? = pendingExports.consumeZtnoteExportTarget()
    fun clearPendingExportStates() = pendingExports.clearAll()

    override fun onCleared() {
        pendingExports.clearAll()
        super.onCleared()
    }

    init {
        viewModelScope.launch {
            repo.vaultErrorFlow.collect { err -> _uiState.update { it.copy(vaultError = err) } }
        }
        if (!_uiState.value.isLocked) {
            val gen = sessionGuard.current()
            viewModelScope.launch {
                val loaded = repo.unlockAndLoadNotes()
                if (!sessionGuard.isActive(gen, repo::isLocked)) return@launch
                _uiState.update { syncDelegate.withSnapshotMeta(it.unlocked(loaded)) }
            }
        }
    }

    private fun buildInitialState(): NotesUiState {
        val prefs = repo.preferences
        val startLocked = prefs.shouldStartLocked(getApplication())
        return NotesUiState(
            isInitialized = startLocked,
            isLocked = startLocked,
            customLabels = prefs.getCustomLabels(),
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
            hasRelayAdmissionKey = prefs.hasRelayAdmissionKey()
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
        activeDirtyDraft = draft
    }

    fun commitEditorChanges(
        snapshot: SecureNote,
        hasUnsavedChanges: Boolean,
        closeEditor: Boolean,
        isNewNote: Boolean = false
    ) {
        if (!hasUnsavedChanges) {
            if (closeEditor) {
                activeDirtyDraft = null
                _uiState.update { it.copy(route = NotesRoute.Board, activeSheet = NotesSheet.None) }
            }
            return
        }
        if (closeEditor) {
            activeDirtyDraft = null
            _uiState.update { it.copy(route = NotesRoute.Board, activeSheet = NotesSheet.None) }
        }
        val gen = sessionGuard.current()
        viewModelScope.launch {
            if (!sessionGuard.isActive(gen, repo::isLocked)) return@launch
            val saved = repo.mutationMutex.withLock {
                if (!sessionGuard.isActive(gen, repo::isLocked)) return@withLock null
                val current = repo.loadNotes().toMutableList()
                val idx = current.indexOfFirst { it.id == snapshot.id }
                if (snapshot.isEffectivelyBlank()) {
                    if (idx >= 0) {
                        current.removeAt(idx)
                        repo.saveNotes(current)
                    }
                    current to (if (isNewNote) "已丢弃空记事" else null)
                } else {
                    if (idx >= 0) current[idx] = snapshot else current.add(0, snapshot)
                    repo.saveNotes(current)
                    current to null
                }
            } ?: return@launch
            if (!sessionGuard.isActive(gen, repo::isLocked)) return@launch
            _uiState.update { state ->
                state.copy(
                    notes = saved.first,
                    snackbarMessage = saved.second ?: state.snackbarMessage
                )
            }
        }
    }

    fun moveToTrash(target: SecureNote) {
        activeDirtyDraft = null
        _uiState.update { it.copy(route = NotesRoute.Board, activeSheet = NotesSheet.None) }
        mutateNotes("已移入回收站") { current ->
            val now = System.currentTimeMillis()
            current.map { n ->
                if (n.id == target.id) n.copy(isTrashed = true, trashedAt = now, isPinned = false, updatedAt = now) else n
            }
        }
    }

    fun duplicateNote(source: SecureNote) {
        val duplicated = source.copy(
            id = UUID.randomUUID().toString(),
            title = if (source.title.isBlank()) "记事副本" else "${source.title} (副本)",
            createdAt = System.currentTimeMillis(),
            updatedAt = System.currentTimeMillis()
        )
        mutateNotes("已创建便签副本") { current -> listOf(duplicated) + current }
    }

    fun mutateNotes(feedback: String? = null, transform: (List<SecureNote>) -> List<SecureNote>) {
        val gen = sessionGuard.current()
        viewModelScope.launch {
            if (!sessionGuard.isActive(gen, repo::isLocked)) return@launch
            val updated = repo.mutationMutex.withLock {
                if (!sessionGuard.isActive(gen, repo::isLocked)) return@withLock null
                val current = repo.loadNotes()
                val next = transform(current)
                repo.saveNotes(next)
                next
            } ?: return@launch
            if (!sessionGuard.isActive(gen, repo::isLocked)) return@launch
            _uiState.update {
                it.copy(notes = updated, selectedNoteIds = emptySet(), snackbarMessage = feedback ?: it.snackbarMessage)
            }
        }
    }

    fun permanentlyDeleteNotes(targetIds: Set<String>) {
        val gen = sessionGuard.current()
        viewModelScope.launch {
            if (!sessionGuard.isActive(gen, repo::isLocked)) return@launch
            val updated = repo.mutationMutex.withLock {
                if (!sessionGuard.isActive(gen, repo::isLocked)) return@withLock null
                repo.mergeDeletedNoteIds(targetIds)
                val next = repo.loadNotes().filterNot { it.id in targetIds }
                repo.saveNotes(next)
                next
            } ?: return@launch
            if (!sessionGuard.isActive(gen, repo::isLocked)) return@launch
            _uiState.update {
                it.copy(
                    notes = updated,
                    selectedNoteIds = emptySet(),
                    activeSheet = NotesSheet.None,
                    snackbarMessage = "已彻底删除所选便签"
                )
            }
        }
    }

    fun emptyTrash() {
        val gen = sessionGuard.current()
        viewModelScope.launch {
            if (!sessionGuard.isActive(gen, repo::isLocked)) return@launch
            val updated = repo.mutationMutex.withLock {
                if (!sessionGuard.isActive(gen, repo::isLocked)) return@withLock null
                val current = repo.loadNotes()
                repo.mergeDeletedNoteIds(current.filter { it.isTrashed }.map { it.id })
                val next = current.filterNot { it.isTrashed }
                repo.saveNotes(next)
                next
            } ?: return@launch
            if (!sessionGuard.isActive(gen, repo::isLocked)) return@launch
            _uiState.update {
                it.copy(notes = updated, selectedNoteIds = emptySet(), activeSheet = NotesSheet.None, snackbarMessage = "回收站已清空")
            }
        }
    }

    fun addCustomLabel(label: String): List<String> {
        val next = repo.addCustomLabel(label)
        _uiState.update { it.copy(customLabels = next) }
        return next
    }

    fun onAppBackgrounded(isChangingConfigurations: Boolean) = securityDelegate.onAppBackgrounded(
        isChangingConfigurations = isChangingConfigurations,
        activeDirtyDraft = activeDirtyDraft,
        flushDirtyDraft = { dirty -> commitEditorChanges(dirty, hasUnsavedChanges = true, closeEditor = false) },
        clearActiveDraft = { activeDirtyDraft = null }
    )

    fun onAppForegrounded(isChangingConfigurations: Boolean) = securityDelegate.onAppForegrounded(
        isChangingConfigurations = isChangingConfigurations,
        activeDirtyDraft = activeDirtyDraft,
        clearActiveDraft = { activeDirtyDraft = null }
    )

    fun lockVaultNow(isManualTrigger: Boolean = false) {
        val previousLocked = _uiState.value.isLocked
        securityDelegate.lockVaultNow(
            activeDirtyDraft = activeDirtyDraft,
            clearActiveDraft = { activeDirtyDraft = null },
            isManualTrigger = isManualTrigger
        )
        if (_uiState.value.isLocked && !previousLocked) {
            clearPendingExportStates()
        }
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

    fun importBackupUri(uri: Uri) {
        viewModelScope.launch {
            exportImport.readUtf8FromUri(uri).fold(
                onSuccess = { raw -> syncDelegate.importEncryptedText(raw) },
                onFailure = { err -> postMessage("读取文件失败: ${err.message}") }
            )
        }
    }

    fun syncNow() = syncDelegate.syncNow()
    fun refreshRemoteVersions() = syncDelegate.refreshRemoteVersions()
    fun pullSelectedVersions(selected: List<RelayApiClient.RemoteVersionMeta>, allowHistoricalRestore: Boolean) =
        syncDelegate.pullSelectedVersions(selected, allowHistoricalRestore)
    fun applyDeletedNotesRecovery(session: DeletedNotesRecoverySession, restoreIds: Set<String>) =
        syncDelegate.applyDeletedNotesRecovery(session, restoreIds)
    fun submitImportPassphrase(rawEnvelopeText: String, passphraseChars: CharArray) =
        syncDelegate.submitImportPassphrase(rawEnvelopeText, passphraseChars)
    fun undoLastSync() = syncDelegate.undoLastSync()
    fun saveServerUrl(url: String) = syncDelegate.saveServerUrl(url)
    fun resetDefaultServerUrl() = syncDelegate.resetDefaultServerUrl()
    fun saveRelayAdmissionKey(chars: CharArray?) = syncDelegate.saveRelayAdmissionKey(chars)
    fun notifySyncKeyChanged() = syncDelegate.notifySyncKeyChanged()
}
