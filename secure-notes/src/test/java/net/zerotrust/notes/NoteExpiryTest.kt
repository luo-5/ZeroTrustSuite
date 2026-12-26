package net.zerotrust.notes

import java.io.File
import kotlinx.coroutines.runBlocking
import net.zerotrust.crypto.SecureBytes
import net.zerotrust.notes.NoteEditorAndSyncConcurrencyTest.MapPrefs
import net.zerotrust.notes.NoteEditorAndSyncConcurrencyTest.MemoryVaultBackend
import net.zerotrust.notes.sync.NotesBackupImportProcessor
import net.zerotrust.notes.sync.NotesMergePlanner
import net.zerotrust.notes.sync.NotesHistoryBatch
import net.zerotrust.sync.LegacyEnvelopeDecoder
import net.zerotrust.sync.VersionedBlindRelaySync
import net.zerotrust.sync.ZeroTrustEnvelopeV3
import net.zerotrust.notes.sync.NotesVersionDiffCalculator
import net.zerotrust.notes.ui.editor.NoteEditorState
import net.zerotrust.notes.ui.writeEditorSnapshot
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class NoteExpiryTest {
    @get:Rule val folder = TemporaryFolder()
    private val start = System.currentTimeMillis()
    private var now = start
    private val deadline = start + 3_600_000L
    private val plain = SecureNote("one", "one", "sample", updatedAt = start)
    private val timed = plain.copy(expiresAt = deadline, updatedAt = start + 1)
    private val keep = plain.copy(id = "keep", title = "keep", content = "separate")
    private val prefs = NotesPreferences(MapPrefs())
    private val backend = MemoryVaultBackend()

    private fun repo(dir: File, locked: Boolean = false) =
        NotesVaultRepository(dir, backend, prefs, initiallyLocked = locked, clock = { now })

    @Test
    fun omittedDefaultPreservesGoldenDigestAndDeadlineIsPrivateContent() {
        assertFalse(plain.toJson().has("expiresAt"))
        assertEquals(0L, SecureNote.fromJson(plain.toJson()).expiresAt)
        assertEquals(0L, SecureNote.fromJson(plain.toJson().put("expiresAt", -1)).expiresAt)
        assertEquals(timed, SecureNote.fromJson(timed.toJson()))
        val hash = NotesMergePlanner.computeContentHash(plain)
        assertEquals("e95f8e0c84e4b5cbf6581beb7f86463d1f30c9f0ad815b700868dd7081ba69c8", hash)
        assertFalse(hash == NotesMergePlanner.computeContentHash(timed))
        assertFalse(NotesMergePlanner.isContentEquivalent(plain, timed))
        assertEquals(1, NotesVersionDiffCalculator.calculate(listOf(plain), listOf(timed)).modified.size)
        val privateRows = NotesVersionDiffCalculator.calculate(listOf(plain), listOf(timed.copy(isLocked = true)))
        assertEquals(NotesVersionDiffCalculator.HIDDEN, privateRows.modified.single().title)
        assertTrue(privateRows.modified.single().lines.isEmpty())
        SecureBytes.use(SyncManager.serializeInnerVaultPayload(listOf(plain))) {
            assertFalse(JSONObject(it.decodeToString()).has("expired_ids"))
        }
    }

    @Test
    fun editorPresetsAreAbsoluteAndMetadataOnlyChangesAreSaved() {
        val expected = listOf(0L, 1L, 24L, 168L, 720L)
        assertEquals(expected, NoteExpiryPreset.entries.map { it.deadline(0) / 3_600_000L })
        assertEquals(0L, NoteExpiryPreset.NEVER.deadline(now))
        assertEquals(Long.MAX_VALUE, NoteExpiryPreset.THIRTY_DAYS.deadline(Long.MAX_VALUE))
        val editor = NoteEditorState(plain)
        assertFalse(editor.hasUnsavedChanges)
        editor.changeExpiry(NoteExpiryPreset.ONE_HOUR.deadline(now))
        assertTrue(editor.hasUnsavedChanges)
        val edited = editor.buildSnapshot(now + 3)
        assertEquals(deadline, edited.expiresAt)
        editor.markSaved(edited)
        assertFalse(editor.hasUnsavedChanges)
        assertEquals(edited, editor.buildSnapshot(now + 90))
        editor.changeExpiry(0)
        assertTrue(editor.hasUnsavedChanges)
        assertEquals(0L, editor.buildSnapshot().expiresAt)
    }

    @Test
    fun exactCutoffIncludesArchivedLockedAndTrashedRowsAndHidesTimerOnPrivateCards() = runBlocking {
        val store = repo(folder.newFolder())
        val scheduled = listOf(timed, timed.copy(id = "locked", isLocked = true),
            timed.copy(id = "archived", isArchived = true), timed.copy(id = "trash", isTrashed = true, trashedAt = start))
        store.saveNotes(scheduled + keep)
        now = deadline - 1
        assertEquals(scheduled + keep, store.loadNotes())
        assertEquals("即将销毁", NoteExpiry.label(deadline, now))
        assertEquals("23 小时后销毁", NoteExpiry.label(start + 23 * 3_600_000L, start))
        assertNull(NoteExpiry.label(deadline, now, NotePrivacyPolicy.isNoteLockedHidden(scheduled[1], emptySet())))
        assertNull(NoteExpiry.label(0L, start))
        now++
        var edits = 0
        store.onMutation = { edits++ }
        assertEquals(listOf(keep), store.loadNotes())
        assertEquals(scheduled.map { it.id }.toSet(), store.getDeletedNoteIds())
        assertEquals(store.getDeletedNoteIds(), store.getExpiredNoteIds())
        assertEquals(listOf(keep), store.loadNotes())
        assertEquals(1, edits)
    }

    @Test
    fun coldLoadUnlockAndRecoveryPurgeBeforePublishing() = runBlocking {
        for (locked in listOf(true, false)) {
            val dir = folder.newFolder()
            now = start
            val item = timed.copy(id = "cold-$locked")
            repo(dir).saveNotes(listOf(item, keep))
            now = deadline
            val reopened = repo(dir, locked)
            if (locked) {
                assertTrue(reopened.loadNotes().isEmpty())
                assertFalse(item.id in reopened.getDeletedNoteIds())
            }
            val live = if (locked) reopened.unlockAndLoadNotes() else reopened.loadNotes()
            assertEquals(listOf(keep), live)
            assertTrue(item.id in reopened.getExpiredNoteIds())
            reopened.lockVault()
            now = start
            assertEquals(listOf(keep), repo(dir).loadNotes())
        }
        val recovered = repo(folder.newFolder(), true)
        now = deadline
        assertEquals(listOf(keep), recovered.recoverVaultFromLockedState(listOf(timed, keep), emptySet()))
        assertTrue(timed.id in recovered.getExpiredNoteIds())
    }

    @Test
    fun oldPreOperationCopyIsScrubbedAndLateDraftCannotResurrectExpiredId() = runBlocking {
        val dir = folder.newFolder()
        val store = repo(dir)
        store.saveNotes(listOf(plain, keep))
        store.savePreOpSnapshot().getOrThrow()
        store.saveNotes(listOf(timed, keep.copy(content = "edited")))
        now = deadline
        assertEquals(listOf("keep"), store.snapshotForTransfer().notes.map { it.id })
        val bytes = backend.readVaultMigrating(File(dir, NotesVaultRepository.PRE_OP_SNAPSHOT_NAME),
            NotesVaultRepository.PRE_OP_SNAPSHOT_AAD).first
        SecureBytes.use(bytes) {
            assertFalse(it.decodeToString().contains(plain.content))
            assertEquals(setOf(plain.id), SyncManager.parseInnerVaultPayload(it).expiredIds)
        }
        store.writeEditorSnapshot(plain.copy(content = "late"))
        store.removeDeletedNoteIds(setOf(plain.id))
        assertEquals(1, store.restorePreOpSnapshot().getOrThrow())
        assertEquals(listOf(keep), store.loadNotes())
        assertEquals(setOf(plain.id), store.getExpiredNoteIds())
    }

    @Test
    fun expiredRemoteCannotCreateAConflictOrBeOfferedAsRecoverable() = runBlocking {
        val dir = folder.newFolder()
        val store = repo(dir)
        store.saveNotes(listOf(plain.copy(content = "local change"), keep))
        store.saveSyncBaselineHashes(listOf(plain, keep))
        now = deadline
        val stage = NotesBackupImportProcessor.commitRemoteMergeLocked(
            store, listOf(timed), emptySet(), "sync", 1, offerDeletedRecovery = false,
            commitSyncMetaImmediately = false
        ) as NotesBackupImportProcessor.MergeCommitStage.Merged
        assertEquals(0, stage.plan.conflictedCount)
        assertEquals(listOf(keep), store.loadNotes())
        assertEquals(setOf(plain.id), stage.allDeleted)
        val historical = NotesBackupImportProcessor.commitRemoteMergeLocked(
            store, listOf(plain), emptySet(), "history", 1, offerDeletedRecovery = true,
            commitSyncMetaImmediately = true
        ) as NotesBackupImportProcessor.MergeCommitStage.Merged
        assertEquals(listOf(keep), historical.plan.mergedNotes)
    }

    @Test
    fun propagatedExpiryWinsAgainstConcurrentPeerEditWithoutSuppressingNormalDeleteConflicts() = runBlocking {
        val outgoing = repo(folder.newFolder())
        outgoing.saveNotes(listOf(timed))
        now = deadline
        val transfer = outgoing.snapshotForTransfer()
        val bytes = SyncManager.serializeInnerVaultPayload(transfer.notes, transfer.deletedIds, transfer.expiredIds)
        val decoded = SecureBytes.use(bytes) {
            val inner = JSONObject(it.decodeToString())
            assertEquals(timed.id, inner.getJSONArray("deleted_ids").getString(0))
            assertFalse(it.decodeToString().contains(plain.content))
            SyncManager.parseInnerVaultPayload(it)
        }
        val other = NotesVaultRepository(folder.newFolder(), backend, NotesPreferences(MapPrefs()))
        other.saveSyncBaselineHashes(listOf(plain, keep))
        other.saveNotes(listOf(plain.copy(content = "edited offline"), keep.copy(content = "changed")))
        other.editingNoteId = { plain.id }
        val stage = NotesBackupImportProcessor.commitRemoteMergeLocked(
            other, decoded.notes, decoded.deletedIds + keep.id, "sync", 1, false, false, decoded.expiredIds
        ) as NotesBackupImportProcessor.MergeCommitStage.Merged
        assertEquals("changed", stage.plan.forkedNotes.single().content)
        assertEquals(setOf(timed.id), other.getExpiredNoteIds())
        assertEquals(1, other.loadNotes().size)
        other.restorePreOpSnapshot().getOrThrow()
        assertEquals(listOf(keep.id), other.loadNotes().map { it.id })
    }

    @Test
    fun decodingOldArraysAndEncodingAtTheBoundaryNeverExposeExpiredRows() {
        val expired = plain.copy(expiresAt = start - 1)
        val raw = JSONArray().put(expired.toJson()).put(keep.toJson()).toString().toByteArray()
        SecureBytes.use(raw) {
            val data = SyncManager.parseInnerVaultPayload(it)
            assertEquals(listOf(keep), data.notes)
            assertEquals(setOf(expired.id), data.deletedIds)
            assertEquals(data.deletedIds, data.expiredIds)
        }
        SecureBytes.use(SyncManager.serializeInnerVaultPayload(listOf(expired, keep))) {
            val data = SyncManager.parseInnerVaultPayload(it)
            assertEquals(listOf(keep), data.notes)
            assertEquals(setOf(expired.id), data.expiredIds)
        }
        assertEquals(listOf(keep), SyncManager.mergeNotes(listOf(keep, plain), listOf(expired)))
    }

    @Test
    fun changesToOnlyTheTimerConvergeWithoutUntimedClones() {
        val unset = plain.copy(updatedAt = timed.updatedAt + 1)
        val tie = plain.copy(updatedAt = timed.updatedAt)
        for ((peer, expected) in listOf(plain to timed, unset to unset, tie to timed)) {
            val rows = listOf(timed, peer)
            for ((a, b) in listOf(rows, rows.reversed())) {
                val plan = NotesMergePlanner.planMerge(listOf(a), listOf(b), currentTimeMs = start)
                assertEquals(listOf(expected), plan.mergedNotes)
                assertEquals(0, plan.conflictedCount)
            }
        }
    }

    @Test
    fun failedPurgeHidesContentAndRetriesWithoutPrematureTombstones() = runBlocking {
        val dir = folder.newFolder()
        var fail = false
        val flaky = object : NotesVaultRepository.VaultCipherBackend by backend {
            override fun writeVaultV2(file: File, plainBytes: ByteArray, purposeAad: ByteArray) {
                if (fail && file.name == NotesVaultRepository.VAULT_FILE_NAME) error("full")
                backend.writeVaultV2(file, plainBytes, purposeAad)
            }
        }
        val store = NotesVaultRepository(dir, flaky, prefs, clock = { now })
        store.saveNotes(listOf(timed, keep))
        fail = true
        now = deadline
        assertEquals(listOf(keep), store.loadNotes())
        assertTrue(store.getDeletedNoteIds().isEmpty())
        assertTrue(store.getLastVaultError() != null)
        assertTrue(runCatching { store.snapshotForTransfer() }.isFailure)
        fail = false
        assertEquals(listOf(keep), store.snapshotForTransfer().notes)
        assertEquals(setOf(timed.id), store.getExpiredNoteIds())
        assertNull(store.getLastVaultError())
        assertTrue(dir.listFiles().orEmpty().none { ".corrupt." in it.name })
    }

    private fun version(time: Long, snapshot: SyncManager.UnpackedVaultData) =
        VersionedBlindRelaySync.DecryptedVersion(
            "v$time", time, time, LegacyEnvelopeDecoder.SourceFormat.ENVELOPE_V3,
            time, "previous", "hash", emptySet(), snapshot
        )

    @Test
    fun aggregateIgnoresSupersededDeadlinesButHonorsExecutedDeletionInEitherOrder() {
        val old = SecureBytes.use(SyncManager.serializeInnerVaultPayload(listOf(timed))) {
            SyncManager.parseInnerVaultPayload(it, deadline)
        }
        assertEquals(setOf(timed.id), old.elapsedTimers.keys)
        val removed = SyncManager.UnpackedVaultData(emptyList(), setOf(timed.id), setOf(timed.id))
        for (newDeadline in listOf(0L, deadline + 5000)) {
            val newer = timed.copy(expiresAt = newDeadline, updatedAt = deadline - 1)
            val recent = version(2, SyncManager.UnpackedVaultData(listOf(newer), emptySet()))
            for (reversed in listOf(false, true)) {
                val versions = listOf(version(1, old), recent)
                val batch = NotesHistoryBatch()
                (if (reversed) versions.reversed() else versions).forEach(batch::add)
                assertEquals(listOf(newer), batch.notes())
                assertTrue(batch.deleted.isEmpty())
                batch.add(version(3, removed))
                batch.add(recent)
                assertTrue(batch.notes().isEmpty())
                assertEquals(setOf(timed.id), batch.expired)
                assertEquals(batch.expired, batch.deleted)
            }
        }
    }

    @Test
    fun preDeadlineLocalCancellationSurvivesOldEncryptedVersionWithoutLosingOtherNotes() = runBlocking {
        val dir = folder.newFolder()
        val store = repo(dir)
        val cancelled = plain.copy(updatedAt = deadline - 1)
        store.saveNotes(listOf(cancelled))
        val stale = SecureBytes.use(SyncManager.serializeInnerVaultPayload(listOf(timed, keep))) {
            SyncManager.parseInnerVaultPayload(it, deadline)
        }
        now = deadline
        NotesBackupImportProcessor.commitRemoteMergeLocked(
            store, stale.notes, stale.deletedIds, "sync", 1, false, false, stale.expiredIds, stale.elapsedTimers
        )
        assertEquals(setOf(keep, cancelled), store.loadNotes().toSet())
        assertTrue(store.getExpiredNoteIds().isEmpty())
        assertTrue(store.getDeletedNoteIds().isEmpty())
        val late = cancelled.copy(updatedAt = deadline)
        assertTrue(NotesMergePlanner.planMerge(listOf(late), listOf(timed), currentTimeMs = now).mergedNotes.isEmpty())
    }

    @Test
    fun expiryMarkersRoundTripInsideV3WithoutAppearingInEnvelopeMetadata() {
        val key = java.util.UUID.randomUUID().toString().toCharArray()
        val kdf = ZeroTrustEnvelopeV3.KdfParams(memoryKb = 1024, iterations = 1, parallelism = 1)
        try {
            val encrypted = SyncManager.exportArmoredBackup(
                "demo", listOf(timed, keep), key, setOf("permanent"), kdf, setOf("removed-at-deadline")
            )
            assertFalse(encrypted.contains("expired_ids"))
            assertFalse(encrypted.contains("removed-at-deadline"))
            val decoded = SyncManager.importArmoredBackupWithMetadata(encrypted, key)
            assertEquals(setOf("permanent", "removed-at-deadline"), decoded.deletedIds)
            assertEquals(setOf("removed-at-deadline"), decoded.expiredIds)
            assertEquals(listOf(timed, keep), decoded.notes)
            assertTrue(decoded.elapsedTimers.isEmpty())
        } finally {
            key.fill('\u0000')
        }
    }
}
