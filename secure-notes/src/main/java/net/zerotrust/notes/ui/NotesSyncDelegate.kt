package net.zerotrust.notes.ui

import android.content.Context
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.launch
import net.zerotrust.sync.AutoSyncResult
import net.zerotrust.sync.sessionAutoSync
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import net.zerotrust.sync.SyncOperation
import net.zerotrust.notes.NotesVaultRepository
import net.zerotrust.notes.sync.DeletedNotesRecoverySession
import net.zerotrust.notes.sync.NotesImportOutcome
import net.zerotrust.notes.sync.NotesSyncActionOutcome
import net.zerotrust.notes.sync.NotesSyncCoordinator
import net.zerotrust.sync.RelayApiClient
import net.zerotrust.sync.VersionedBlindRelaySync
import java.util.Arrays

internal class NotesSyncDelegate(
    context: Context,
    private val scope: CoroutineScope,
    private val repo: NotesVaultRepository,
    private val syncCoordinator: NotesSyncCoordinator,
    private val uiState: MutableStateFlow<NotesUiState>,
    private val sessionGuard: NotesSessionGuard
) {
    private val operation = SyncOperation(scope) {
        val message = repo.getLastVaultError()?.takeIf { it == net.zerotrust.notes.NotesVaultEncoding.LIMIT_MESSAGE }
            ?: "操作未完成，请检查金库、密钥和本地存储后重试"
        uiState.update { it.withSyncBusy(false, message, isError = true).copy(snackbarMessage = message) }
    }

    val autoSync = sessionAutoSync(
        context, scope,
        ready = uiState.map { state ->
            state.isInitialized && !state.isLocked && state.vaultError == null && state.activeSheet == NotesSheet.None &&
                (state.route == NotesRoute.Board || state.route is NotesRoute.Editor || state.route == NotesRoute.SyncCenter)
        },
        unlocked = { !uiState.value.isLocked && repo.isUnlocked() && repo.getLastVaultError() == null },
        attempt = ::syncQuietly
    )

    init {
        repo.onMutation = autoSync::markLocalChange
        repo.editingNoteId = { (uiState.value.route as? NotesRoute.Editor)?.initialNote?.id }
        scope.launch { autoSync.status.collect { value -> uiState.update { it.copy(autoSync = value) } } }
    }

    private fun classify(outcome: NotesSyncActionOutcome): AutoSyncResult = when (outcome) {
        is NotesSyncActionOutcome.Completed ->
            if (outcome.uploadFailed) AutoSyncResult.UPLOAD_FAILED else AutoSyncResult.SYNCED
        is NotesSyncActionOutcome.Failure -> AutoSyncResult.FAILED
        else -> AutoSyncResult.REVIEW
    }

    private suspend fun syncQuietly(): AutoSyncResult = operation.runAutomatic {
        if (uiState.value.isSyncing) return@runAutomatic AutoSyncResult.BUSY
        val gen = sessionGuard.current()
        uiState.update { it.withSyncBusy(true, "正在自动同步…") }
        try {
            val outcome = syncCoordinator.syncNow()
            currentCoroutineContext().ensureActive()
            if (outcome is NotesSyncActionOutcome.Completed && sessionGuard.isActive(gen, repo::isLocked)) {
                val notes = repo.loadNotes()
                if (sessionGuard.isActive(gen, repo::isLocked)) {
                    uiState.update { withSnapshotMeta(it.copy(notes = notes)) }
                }
            }
            classify(outcome)
        } finally {
            if (sessionGuard.isActive(gen, repo::isLocked)) {
                uiState.update { if (it.syncStatusMessage == "正在自动同步…") it.withSyncBusy(false, null) else it }
            }
        }
    }

    fun cancelPending() = operation.cancel()

    private fun resetSyncContext() {
        cancelPending()
        uiState.update {
            withSnapshotMeta(it.withSyncBusy(false, null).copy(
                remoteVersions = emptyList(), totalVersionsOnServer = 0, versionPreview = null,
                activeSheet = if (it.activeSheet is NotesSheet.DeletedNotesRecovery) NotesSheet.None else it.activeSheet
            ))
        }
    }

    fun withSnapshotMeta(state: NotesUiState): NotesUiState = state.copy(
        customLabels = if (state.isLocked) emptyList() else repo.getCustomLabels(),
        canUndoLastSync = repo.hasPreOpSnapshot(),
        preOpSnapshotTimestampMs = repo.getPreOpSnapshotTimestamp(),
        highWaterSeq = syncCoordinator.getHighWaterSeq(),
        lastSyncTimeMs = repo.preferences.getLastCloudSyncMs(),
        serverUrl = syncCoordinator.getServerUrl(),
        hasRelayAdmissionKey = syncCoordinator.hasRelayAdmissionKey()
    )

    fun syncNow() {
        if (uiState.value.isSyncing || repo.isLocked()) return
        val gen = sessionGuard.current()
        operation.launch {
            uiState.update { it.withSyncBusy(true, "正在与零知识盲中继同步...") }
            val outcome = autoSync.manualSync(syncCoordinator::syncNow, ::classify)
            if (!sessionGuard.isActive(gen, repo::isLocked)) return@launch
            handleSyncOutcome(outcome)
        }
    }

    fun refreshRemoteVersions() {
        if (repo.isLocked()) return
        val gen = sessionGuard.current()
        operation.launch {
            uiState.update { it.withSyncBusy(true, "正在拉取云端版本列表...") }
            val res = syncCoordinator.fetchVersionList(limit = 20)
            if (!sessionGuard.isActive(gen, repo::isLocked)) return@launch
            when (res) {
                is VersionedBlindRelaySync.VersionListResult.Success -> {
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
                    uiState.update { it.withSyncBusy(false, res.error, isError = true) }
                }
            }
        }
    }

    fun compareVersion(version: RelayApiClient.RemoteVersionMeta, historical: Boolean) {
        if (uiState.value.isSyncing || repo.isLocked()) return
        val gen = sessionGuard.current()
        operation.launch {
            uiState.update { it.withSyncBusy(true, "正在只读解密并对比版本...") }
            val preview = syncCoordinator.compareVersion(version, historical, uiState.value.sessionUnlockedNoteIds)
            if (!sessionGuard.isActive(gen, repo::isLocked)) return@launch
            uiState.update { state ->
                when {
                    state.route != NotesRoute.VersionPicker -> state.withSyncBusy(false, null)
                    preview == null -> state.withSyncBusy(false, "无法验证此版本，请刷新后重试", true)
                    else -> state.withSyncBusy(false, null).copy(versionPreview = preview)
                }
            }
        }
    }

    fun pullSelectedVersions(
        selected: List<RelayApiClient.RemoteVersionMeta>,
        allowHistoricalRestore: Boolean,
        reviewed: net.zerotrust.notes.sync.NotesVersionPreview? = null
    ) {
        if (uiState.value.isSyncing || repo.isLocked()) return
        if (uiState.value.versionPreview !== reviewed) return
        val gen = sessionGuard.current()
        operation.launch {
            uiState.update { it.withSyncBusy(true, "正在下载并串行解密所选版本...").copy(versionPreview = null) }
            val outcome = syncCoordinator.pullVersionsAndPlan(
                selectedVersions = selected,
                reviewed = reviewed,
                allowHistoricalRestore = allowHistoricalRestore,
                pushAfterAutoMerge = false,
                sourceLabel = "云端历史版本",
                onProgress = { cur, total, versionId ->
                    if (sessionGuard.isActive(gen, repo::isLocked)) {
                        uiState.update { it.withSyncBusy(true, "正在解密版本 [$cur / $total]: $versionId") }
                    }
                }
            )
            if (!sessionGuard.isActive(gen, repo::isLocked)) return@launch
            handleSyncOutcome(outcome, returnToBoardOnComplete = true)
        }
    }

    fun applyDeletedNotesRecovery(
        session: DeletedNotesRecoverySession,
        restoreNoteIds: Set<String>
    ) {
        if (repo.isLocked()) return
        val gen = sessionGuard.current()
        operation.launch {
            uiState.update { it.withSyncBusy(true, "正在恢复并合并所选记录...") }
            val outcome = syncCoordinator.applyDeletedNotesRecovery(session, restoreNoteIds)
            if (!sessionGuard.isActive(gen, repo::isLocked)) return@launch
            handleSyncOutcome(outcome, returnToBoardOnComplete = true)
        }
    }

    fun importEncryptedText(rawText: String) {
        if (uiState.value.isSyncing || repo.isLocked()) return
        val gen = sessionGuard.current()
        operation.launch {
            uiState.update { it.withSyncBusy(true, "正在校验并尝试本机密钥解密...") }
            val outcome = syncCoordinator.tryImportBackupOrNoteText(rawText, explicitPassphrase = null)
            if (!sessionGuard.isActive(gen, repo::isLocked)) return@launch
            handleImportOutcome(outcome)
        }
    }

    fun submitImportPassphrase(rawEnvelopeText: String, passphraseChars: CharArray) {
        val passClone = passphraseChars.clone()
        Arrays.fill(passphraseChars, '\u0000')
        if (repo.isLocked()) {
            Arrays.fill(passClone, '\u0000')
            return
        }
        val gen = sessionGuard.current()
        val started = operation.launch {
            uiState.update {
                val sheet = it.activeSheet as? NotesSheet.ImportPassphrase
                if (sheet != null) it.copy(activeSheet = sheet.copy(isBusy = true, errorMessage = null))
                else it
            }
            val outcome = try {
                syncCoordinator.tryImportBackupOrNoteText(rawEnvelopeText, explicitPassphrase = passClone)
            } finally {
                Arrays.fill(passClone, '\u0000')
            }
            if (!sessionGuard.isActive(gen, repo::isLocked)) return@launch
            handleImportOutcome(outcome)
        }
        if (!started) passClone.fill('\u0000')
    }

    fun undoLastSync() {
        if (repo.isLocked()) return
        val gen = sessionGuard.current()
        operation.launch {
            uiState.update { it.withSyncBusy(true, "正在从前置快照回滚...") }
            val res = syncCoordinator.undoLastMerge()
            if (!sessionGuard.isActive(gen, repo::isLocked)) return@launch
            res.fold(
                onSuccess = { restored ->
                    uiState.update {
                        withSnapshotMeta(
                            it.copy(
                                notes = restored,
                                isSyncing = false,
                                syncStatusMessage = "已成功回滚至操作前快照",
                                isSyncError = false,
                                snackbarMessage = "已回滚上次同步/合并"
                            )
                        )
                    }
                },
                onFailure = { err ->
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
        outcome: NotesSyncActionOutcome,
        returnToBoardOnComplete: Boolean = false
    ) {
        when (outcome) {
            is NotesSyncActionOutcome.Completed -> {
                uiState.update {
                    val targetRoute = if (returnToBoardOnComplete && it.route == NotesRoute.VersionPicker) {
                        NotesRoute.Board
                    } else {
                        it.route
                    }
                    withSnapshotMeta(
                        it.copy(
                            notes = outcome.notes,
                            isSyncing = false,
                            syncStatusMessage = outcome.message,
                            isSyncError = false,
                            activeSheet = NotesSheet.None,
                            route = targetRoute,
                            snackbarMessage = outcome.message
                        )
                    )
                }
            }
            is NotesSyncActionOutcome.RequiresDeletedNotesRecovery -> {
                uiState.update {
                    withSnapshotMeta(
                        it.copy(
                            isSyncing = false,
                            syncStatusMessage = outcome.noticeMessage,
                            isSyncError = false,
                            activeSheet = NotesSheet.DeletedNotesRecovery(outcome.session)
                        )
                    )
                }
            }
            is NotesSyncActionOutcome.Failure -> {
                uiState.update {
                    it.withSyncBusy(false, outcome.message, isError = true)
                        .copy(snackbarMessage = outcome.message)
                }
            }
        }
    }

    private fun handleImportOutcome(outcome: NotesImportOutcome) {
        when (outcome) {
            is NotesImportOutcome.Completed -> {
                uiState.update {
                    withSnapshotMeta(
                        it.copy(
                            notes = outcome.notes,
                            isSyncing = false,
                            syncStatusMessage = outcome.message,
                            isSyncError = false,
                            activeSheet = NotesSheet.None,
                            snackbarMessage = outcome.message
                        )
                    )
                }
            }
            is NotesImportOutcome.PassphraseRequired -> {
                uiState.update {
                    it.withSyncBusy(false, null, isError = false).copy(
                        activeSheet = NotesSheet.ImportPassphrase(
                            rawEnvelopeText = outcome.rawEnvelopeText,
                            isBusy = false,
                            errorMessage = null
                        )
                    )
                }
            }
            is NotesImportOutcome.WrongPassphrase -> {
                uiState.update {
                    val sheet = it.activeSheet as? NotesSheet.ImportPassphrase
                    it.withSyncBusy(false, outcome.errorMessage, isError = true).copy(
                        activeSheet = sheet?.copy(isBusy = false, errorMessage = outcome.errorMessage)
                            ?: NotesSheet.None,
                        snackbarMessage = outcome.errorMessage
                    )
                }
            }
            is NotesImportOutcome.Failure -> {
                uiState.update {
                    it.withSyncBusy(false, outcome.errorMessage, isError = true)
                        .copy(activeSheet = NotesSheet.None, snackbarMessage = outcome.errorMessage)
                }
            }
        }
    }
}
