package net.zerotrust.notes.ui

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.withLock
import net.zerotrust.notes.NoteExpiry
import net.zerotrust.notes.NotesVaultRepository
import net.zerotrust.notes.SecureNote
import net.zerotrust.notes.isExpired

/** A single cancellable deadline for the unlocked foreground session, including any open preview. */
internal class NotesExpiryMonitor(
    private val scope: CoroutineScope,
    private val repo: NotesVaultRepository,
    private val state: MutableStateFlow<NotesUiState>,
    private val session: NotesSessionGuard,
    private val pause: suspend (Long) -> Unit = { delay(it) },
    private val discard: (Set<String>) -> Unit
) {
    private data class Draft(val id: String, val deadline: Long)
    private val draft = MutableStateFlow<Draft?>(null)
    private val active = MutableStateFlow(false)

    init {
        repo.onExpired = { expired ->
            scope.launch {
                if (!state.value.isLocked) removeFromScreen(expired)
            }
        }
        scope.launch {
            combine(active, state, draft) { foreground, ui, editing ->
                if (!foreground || ui.isLocked || !ui.isInitialized) return@combine 0L
                val sheetDeadline = when (val sheet = ui.activeSheet) {
                    is NotesSheet.SingleNoteEncryptExport -> sheet.snapshot.expiresAt
                    is NotesSheet.DeletedNotesRecovery -> NoteExpiry.earliest(sheet.session.remoteNotes)
                    else -> 0L
                }
                listOfNotNull(
                    NoteExpiry.earliest(ui.notes), sheetDeadline, ui.versionPreview?.validUntil,
                    (ui.route as? NotesRoute.Editor)?.initialNote?.expiresAt, editing?.deadline
                ).filter { it > 0 }.minOrNull() ?: 0L
            }.distinctUntilChanged().collectLatest { deadline ->
                if (deadline == 0L) return@collectLatest
                while (true) {
                    val remaining = deadline - repo.clock()
                    if (remaining <= 0L) break
                    // Re-evaluate wall-clock changes while a note is left open.
                    pause(remaining.coerceAtMost(60_000L))
                }
                sweep()
            }
        }
    }

    fun trackDraft(note: SecureNote?) {
        draft.value = note?.takeIf { it.expiresAt > 0 }?.let { Draft(it.id, it.expiresAt) }
    }

    fun foreground(value: Boolean) {
        active.value = value
        if (value) sweep()
    }

    private fun sweep() {
        val ui = state.value
        if (!active.value || ui.isLocked || !ui.isInitialized || repo.isLocked()) return
        val now = repo.clock()
        val expired = NoteExpiry.dueIds(ui.notes, now).toMutableSet()
        val editor = (ui.route as? NotesRoute.Editor)?.initialNote
        if (editor != null && editor.isExpired(now)) expired.add(editor.id)
        draft.value?.takeIf { it.deadline <= now }?.let { expired.add(it.id) }
        when (val sheet = ui.activeSheet) {
            is NotesSheet.SingleNoteEncryptExport -> if (sheet.snapshot.isExpired(now)) expired.add(sheet.snapshot.id)
            is NotesSheet.DeletedNotesRecovery -> expired.addAll(NoteExpiry.dueIds(sheet.session.remoteNotes, now))
            else -> Unit
        }
        // Hide content synchronously on resume, before waiting for the encrypted write.
        removeFromScreen(expired)
        val gen = session.current()
        scope.launch {
            repo.mutationMutex.withLock {
                if (session.isActive(gen, repo::isLocked)) repo.loadNotes()
            }
        }
    }

    private fun removeFromScreen(ids: Set<String>) {
        val now = repo.clock()
        state.update { it.afterExpiry(ids, now) }
        if (ids.isNotEmpty()) {
            if (draft.value?.id in ids) draft.value = null
            discard(ids)
        }
    }
}

internal fun NotesUiState.afterExpiry(expired: Set<String>, nowMs: Long): NotesUiState {
    val stalePreview = (versionPreview?.validUntil ?: 0L) in 1..nowMs
    if (isLocked || (expired.isEmpty() && !stalePreview)) return this
    val closeEditor = (route as? NotesRoute.Editor)?.initialNote?.id in expired
    val closeSheet = when (val sheet = activeSheet) {
        is NotesSheet.SingleNoteEncryptExport -> sheet.snapshot.id in expired
        is NotesSheet.DeletedNotesRecovery -> sheet.session.remoteNotes.any { it.id in expired }
        is NotesSheet.ConfirmPermanentDelete -> sheet.targetIds.any { it in expired }
        NotesSheet.BatchLabelAssign, NotesSheet.BatchColorPicker -> selectedNoteIds.any { it in expired }
        else -> false
    }
    return copy(
        notes = notes.filterNot { it.id in expired },
        selectedNoteIds = selectedNoteIds - expired,
        sessionUnlockedNoteIds = sessionUnlockedNoteIds - expired,
        route = if (closeEditor) NotesRoute.Board else route,
        activeSheet = if (closeEditor || closeSheet) NotesSheet.None else activeSheet,
        versionPreview = null,
        snackbarMessage = if (closeEditor) "记事已到期" else snackbarMessage
    )
}
