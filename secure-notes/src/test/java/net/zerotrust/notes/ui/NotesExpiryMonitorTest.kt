package net.zerotrust.notes.ui

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import net.zerotrust.notes.NoteEditorAndSyncConcurrencyTest.MapPrefs
import net.zerotrust.notes.NoteEditorAndSyncConcurrencyTest.MemoryVaultBackend
import net.zerotrust.notes.NotesPreferences
import net.zerotrust.notes.NotesVaultRepository
import net.zerotrust.notes.SecureNote
import net.zerotrust.notes.sync.DeletedNotesRecoverySession
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class NotesExpiryMonitorTest {
    @get:Rule val folder = TemporaryFolder()
    private val start = System.currentTimeMillis()
    private var now = start
    private val timed = SecureNote("temporary", "demo", "short lived", expiresAt = start + 2000)
    private val stable = SecureNote("normal", "title", "keep")
    private val items = listOf(timed, stable)
    private val initial = NotesUiState(
        isInitialized = true, notes = items, sessionUnlockedNoteIds = setOf(timed.id),
        selectedNoteIds = setOf(timed.id, stable.id), route = NotesRoute.Editor(timed, false),
        activeSheet = NotesSheet.SingleNoteEncryptExport(timed)
    )

    @Test
    fun expiryRemovesEditorSelectionPrivateAccessAndRecoveryState() {
        val closed = initial.afterExpiry(setOf(timed.id), timed.expiresAt)
        assertEquals(NotesRoute.Board, closed.route)
        assertEquals(listOf(stable), closed.notes)
        assertTrue(closed.sessionUnlockedNoteIds.isEmpty())
        assertEquals(setOf(stable.id), closed.selectedNoteIds)
        assertEquals(NotesSheet.None, closed.activeSheet)
        val recovery = DeletedNotesRecoverySession("history", items, emptySet(), listOf(timed), 1)
        val board = initial.copy(route = NotesRoute.Board, activeSheet = NotesSheet.DeletedNotesRecovery(recovery))
        assertEquals(NotesSheet.None, board.afterExpiry(setOf(timed.id), timed.expiresAt).activeSheet)
        assertEquals(board.locked(), board.locked().afterExpiry(setOf(timed.id), timed.expiresAt))
    }

    @Test
    fun pendingExportIsRevokedAndPassphraseWipedEvenIfPickerReturnsFirst() {
        val pending = NotesPendingExportBuffer()
        val key = CharArray(20) { 'm' }
        pending.setFullBackupPayload(PreparedNotesBackup("sealed"))
        pending.setMarkdownExportNote(stable)
        pending.setZtnoteExportTarget(timed, key)
        pending.discardExpired(setOf(timed.id))
        assertTrue(key.all { it == '\u0000' })
        assertNull(pending.consumeFullBackupPayload())
        assertEquals(stable, pending.consumeMarkdownExportNote())
        assertNull(pending.consumeZtnoteExportTarget())
        val expired = timed.copy(expiresAt = start - 1)
        val other = CharArray(20) { 'm' }
        pending.setMarkdownExportNote(expired)
        pending.setZtnoteExportTarget(expired, other)
        assertNull(pending.consumeMarkdownExportNote())
        assertNull(pending.consumeZtnoteExportTarget())
        assertTrue(other.all { it == '\u0000' })
    }

    private fun repository() = NotesVaultRepository(
        folder.newFolder(), MemoryVaultBackend(), NotesPreferences(MapPrefs()), clock = { now }
    )

    @Test
    fun foregroundTimerClosesIdleEditorAndCommitsDeletion() = runBlocking {
        val owner = CoroutineScope(coroutineContext + SupervisorJob())
        try {
            val repo = repository()
            repo.saveNotes(items)
            val state = MutableStateFlow(initial)
            val waits = Channel<Long>(Channel.UNLIMITED)
            val alarms = Channel<Unit>(Channel.UNLIMITED)
            val discarded = mutableSetOf<String>()
            val monitor = NotesExpiryMonitor(owner, repo, state, NotesSessionGuard(), pause = {
                waits.send(it)
                alarms.receive()
            }) { discarded.addAll(it) }
            monitor.trackDraft(timed)
            monitor.foreground(true)
            withTimeout(5000) {
                assertEquals(2000L, waits.receive())
                assertEquals(items, repo.loadNotes())
                now = timed.expiresAt
                alarms.send(Unit)
                state.first { it.route == NotesRoute.Board }
                assertEquals(setOf(timed.id), discarded)
                assertEquals(listOf(stable), state.value.notes)
                assertEquals(setOf(timed.id), repo.snapshotForTransfer().expiredIds)
            }
        } finally {
            owner.cancel()
        }
    }

    @Test
    fun resumeHidesExpiredContentBeforeIOAndDoesNotUnlockALockedSession() = runBlocking {
        val owner = CoroutineScope(coroutineContext + SupervisorJob())
        try {
            val repo = repository()
            repo.saveNotes(items)
            val state = MutableStateFlow(initial)
            val monitor = NotesExpiryMonitor(owner, repo, state, NotesSessionGuard()) {}
            monitor.foreground(false)
            now = timed.expiresAt
            assertEquals(items, state.value.notes)
            monitor.foreground(true)
            assertEquals(listOf(stable), state.value.notes)
            assertEquals(setOf(timed.id), repo.snapshotForTransfer().expiredIds)
            monitor.foreground(false)
            repo.lockVault()
            state.value = state.value.locked()
            monitor.foreground(true)
            assertTrue(state.value.isLocked)
            assertFalse(repo.isUnlocked())
            assertFalse(repo.debugHasInMemoryNotes())
        } finally {
            owner.cancel()
        }
    }

    @Test
    fun documentPermissionDoesNotOutliveACompletedSelectionOrLock() {
        val pending = NotesPendingExportBuffer()
        assertFalse(pending.consumeImportRequest())
        pending.requestImport()
        assertTrue(pending.consumeImportRequest())
        assertFalse(pending.consumeImportRequest())
        pending.requestImport()
        pending.clearAll()
        assertFalse(pending.consumeImportRequest())
    }

    @Test
    fun pendingFullBackupExpiresWhileWaitingForDocumentSelection() {
        val pending = NotesPendingExportBuffer()
        val backup = PreparedNotesBackup("encrypted", timed.expiresAt)
        pending.setFullBackupPayload(backup)
        assertEquals(backup, pending.consumeFullBackupPayload(timed.expiresAt - 1))
        pending.setFullBackupPayload(backup)
        assertNull(pending.consumeFullBackupPayload(timed.expiresAt))
        assertNull(pending.consumeFullBackupPayload(timed.expiresAt - 1))
        val permanent = PreparedNotesBackup("encrypted")
        pending.setFullBackupPayload(permanent)
        assertEquals(permanent, pending.consumeFullBackupPayload(Long.MAX_VALUE))
    }

    @Test
    fun missingDocumentProviderOrClosedVaultDiscardsAllPendingActions() {
        val pending = NotesPendingExportBuffer()
        var attempts = 0
        for (active in listOf(true, false)) {
            val chars = CharArray(20) { 'x' }
            pending.requestImport()
            pending.setMarkdownExportNote(stable)
            pending.setZtnoteExportTarget(stable, chars)
            pending.setFullBackupPayload(PreparedNotesBackup("encrypted"))
            assertFalse(pending.launchPicker(active) { attempts++; error("No document provider") })
            assertFalse(pending.consumeImportRequest())
            assertNull(pending.consumeZtnoteExportTarget())
            assertNull(pending.consumeMarkdownExportNote())
            assertNull(pending.consumeFullBackupPayload())
            assertTrue(chars.all { it == '\u0000' })
        }
        assertEquals(1, attempts)
        pending.requestImport()
        assertTrue(pending.launchPicker(true) { attempts++ })
        assertTrue(pending.consumeImportRequest())
        assertEquals(2, attempts)
    }
}
