package net.zerotrust.notes

import java.util.UUID
import net.zerotrust.crypto.SecureBytes
import net.zerotrust.notes.sync.NotesHistoryBatch
import net.zerotrust.notes.sync.NotesMergePlanner
import net.zerotrust.notes.sync.NotesVersionDiffCalculator
import net.zerotrust.notes.sync.NotesVersionPreview
import net.zerotrust.notes.ui.NotesUiState
import net.zerotrust.notes.ui.editor.NoteEditorState
import net.zerotrust.sync.LegacyEnvelopeDecoder
import net.zerotrust.sync.RelayApiClient
import net.zerotrust.sync.VersionedBlindRelaySync
import net.zerotrust.sync.ZeroTrustEnvelopeV3
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class NoteAttachmentAndDiffTest {
    private val blank = SecureNote(id = "a", title = "", content = "")
    private val diff = NotesVersionDiffCalculator
    private fun image(size: Int = 40, seed: Int = 2): NoteAttachment =
        SecureBytes.use(ByteArray(size) { (seed + it).toByte() }) { NoteAttachment.fromEncoded(it, 1600, 1200) }

    @Test
    fun imageOnlyNotesSurviveJsonAndOldNotesHaveNoNewFields() {
        assertFalse(blank.toJson().has("attachments"))
        assertEquals(blank, SecureNote.fromJson(blank.toJson()))
        val element = image()
        val note = blank.copy(attachments = listOf(element))
        assertFalse(note.isEffectivelyBlank())
        assertEquals(note, SecureNote.fromJson(note.toJson()))
        assertFalse(element.toString().contains(element.dataBase64))
        var borrowed: ByteArray? = null
        element.useImageBytes { borrowed = it }
        assertTrue(checkNotNull(borrowed).all { it == 0.toByte() })
    }

    @Test
    fun rejectsOverBudgetCountDimensionsOrDamagedData() {
        val max = image(NoteAttachment.MAX_BYTES)
        val valid = blank.copy(attachments = List(4) { max.copy(id = "img-$it") })
        assertEquals(4, SecureNote.fromJson(valid.toJson()).attachments.size)
        assertThrows(IllegalArgumentException::class.java) { image(NoteAttachment.MAX_BYTES + 1) }
        assertThrows(IllegalArgumentException::class.java) { valid.copy(attachments = valid.attachments + max) }
        val json = valid.toJson()
        json.getJSONArray("attachments").put(max.toJson())
        assertThrows(IllegalArgumentException::class.java) { SecureNote.fromJson(json) }
        assertThrows(IllegalArgumentException::class.java) { max.copy(width = 1601) }
        assertThrows(IllegalArgumentException::class.java) { max.copy(height = 0) }
        assertThrows(IllegalArgumentException::class.java) { NoteAttachment.fromJson(max.toJson().put("sha256", "0".repeat(64))) }
        assertThrows(IllegalArgumentException::class.java) { max.copy(dataBase64 = "short") }
        assertThrows(IllegalArgumentException::class.java) { blank.copy(attachments = listOf(max, max)) }
    }

    @Test
    fun budgetCountsTotalEncodedBytesAndTombstones() {
        val item = image(NoteAttachment.MAX_BYTES)
        val many = List(5) { index ->
            SecureNote(id = "n$index", title = "记录", content = "", attachments = List(4) { item.copy(id = "img$it") })
        }
        SecureBytes.use(SyncManager.serializeInnerVaultPayload(many.take(4))) { encoded ->
            assertTrue(encoded.size < NotesVaultEncoding.MAX_BYTES)
            assertEquals(many.take(4), SyncManager.parseInnerVaultPayload(encoded).notes)
        }
        val failure = assertThrows(IllegalArgumentException::class.java) { NotesVaultEncoding.requireFits(many, emptySet()) }
        assertEquals(NotesVaultEncoding.LIMIT_MESSAGE, failure.message)
        val ids = setOf("删".repeat(1024 * 1024))
        assertThrows(IllegalArgumentException::class.java) { NotesVaultEncoding.requireFits(many.take(4), ids) }
    }

    @Test
    fun attachmentsRoundTripInV3VaultSingleAndCloud() {
        val note = blank.copy(attachments = listOf(image()))
        val key = UUID.randomUUID().toString().toCharArray()
        val kdf = ZeroTrustEnvelopeV3.KdfParams(memoryKb = 1024, iterations = 1, parallelism = 1)
        try {
            for (text in listOf(
                SyncManager.exportSingleNoteEncrypted(note, key, kdfParams = kdf),
                SyncManager.exportArmoredBackup("test", listOf(note), key, kdfParams = kdf),
                SyncManager.sealEnvelopeV3("test", listOf(note), key, kdfParams = kdf)
            )) {
                assertFalse(text.contains(note.attachments.single().dataBase64))
                assertEquals(listOf(note), SyncManager.importArmoredBackup(text, key))
            }
        } finally {
            key.fill('\u0000')
        }
    }

    @Test
    fun editorAndMergeDetectOnlyImageChanges() {
        val editor = NoteEditorState(blank)
        val attachment = image()
        editor.addImage(attachment)
        assertTrue(editor.hasUnsavedChanges)
        val saved = editor.buildSnapshot()
        editor.markSaved(saved)
        assertFalse(editor.hasUnsavedChanges)
        editor.removeImage(attachment.id)
        assertTrue(editor.hasUnsavedChanges)
        assertTrue(editor.buildSnapshot().isEffectivelyBlank())
        val changed = saved.copy(attachments = listOf(image(seed = 3)))
        val planner = NotesMergePlanner
        val hash = planner.computeContentHash(saved)
        assertNotEquals(hash, planner.computeContentHash(changed))
        assertFalse(planner.isContentEquivalent(saved, changed))
        val plan = planner.planMerge(listOf(saved), listOf(changed), baselineHashes = mapOf(saved.id to hash))
        assertEquals(listOf(changed), plan.mergedNotes)
    }

    @Test
    fun hiddenImageOnlyNotesExposeNoThumbnailsCountsOrImageMetadata() {
        val locked = blank.copy(attachments = listOf(image()), isLocked = true)
        assertTrue(NotePrivacyPolicy.visibleAttachments(locked, emptySet()).isEmpty())
        assertEquals(locked.attachments, NotePrivacyPolicy.visibleAttachments(locked, setOf(locked.id)))
        val updated = locked.copy(attachments = listOf(image(seed = 4)))
        val entry = diff.calculate(listOf(locked), listOf(updated)).modified.single()
        assertEquals(NotesVersionDiffCalculator.HIDDEN, entry.title)
        assertTrue(entry.lines.isEmpty())
        val visible = diff.calculate(listOf(locked), listOf(updated), setOf(locked.id)).modified.single()
        assertTrue(visible.lines.single().contains("图片变更"))
    }

    @Test
    fun summarizesAddRemoveModifyAndSkipsUnchanged() {
        val local = blank.copy(title = "local", content = "one\ntwo\nthree")
        val other = local.copy(id = "b")
        val same = local.copy(id = "stable")
        val remote = local.copy(content = "one\nchanged\nthree")
        val plus = remote.copy(id = "c", title = "added")
        val summary = diff.calculate(
            listOf(local, other, same),
            listOf(remote, plus, same.copy(updatedAt = 2L))
        )
        assertEquals("added", summary.added.single().title)
        assertEquals("local", summary.removed.single().title)
        assertEquals(listOf("− 2  two", "+ 2  changed"), summary.modified.single().lines)
        assertFalse(summary.isEmpty)
        assertTrue(diff.calculate(listOf(same), listOf(same)).isEmpty)
    }

    @Test
    fun insertedLinesDoNotShiftEntirePreviewAndLongTextIsClipped() {
        val before = blank.copy(content = "first\nlast")
        val after = blank.copy(content = "first\nmiddle\nlast")
        assertEquals(listOf("+ 2  middle"), diff.calculate(listOf(before), listOf(after)).modified.single().lines)
        assertEquals(listOf("− 2  middle"), diff.calculate(listOf(after), listOf(before)).modified.single().lines)
        val large = blank.copy(content = ("x".repeat(500) + "\n").repeat(200))
        val lines = diff.calculate(listOf(), listOf(large)).added.single().lines
        assertTrue(lines.size <= 4 && lines.all { it.length < 110 })
    }

    @Test
    fun masksLockedChangesInEitherDirectionIncludingTitleAndRemovedEntries() {
        val secret = blank.copy(title = "internal-name", content = "internal-body", isLocked = true)
        val plain = blank.copy(title = "prior-name", content = "prior-body")
        val summaries = listOf(
            diff.calculate(listOf(plain), listOf(secret)),
            diff.calculate(listOf(secret), listOf(plain)),
            diff.calculate(listOf(secret), emptyList()),
            diff.calculate(emptyList(), listOf(secret))
        )
        summaries.forEach {
            val entry = (it.modified + it.added + it.removed).single()
            assertEquals(NotesVersionDiffCalculator.HIDDEN, entry.title)
            assertTrue(entry.lines.isEmpty())
            assertFalse(it.toString().contains("internal-"))
            assertFalse(it.toString().contains("prior-"))
        }
        assertEquals(secret.title, diff.calculate(listOf(plain), listOf(secret), setOf("a")).modified.single().title)
    }

    @Test
    fun snapshotIdentityAndCipherHashAreBoundToPreviewAndLockClearsIt() {
        val note = blank.copy(content = "sample")
        val meta = RelayApiClient.RemoteVersionMeta("snapshot", 1, 1, 1)
        val preview = NotesVersionPreview(meta, true, "digest", diff.calculate(emptyList(), listOf(note)))
        preview.requireMatch(meta.versionId, "digest")
        assertThrows(IllegalArgumentException::class.java) { preview.requireMatch("other", "digest") }
        assertThrows(IllegalArgumentException::class.java) { preview.requireMatch(meta.versionId, "different") }
        val state = NotesUiState(notes = listOf(note), versionPreview = preview)
        assertNull(state.locked().versionPreview)
        assertTrue(state.locked().notes.isEmpty())
    }

    @Test
    fun selectingMultipleVersionsKeepsOnlyTheNewestCopyOfAnImageByNoteId() {
        fun snapshot(time: Long, note: SecureNote) = VersionedBlindRelaySync.DecryptedVersion(
            "v$time", time, time, LegacyEnvelopeDecoder.SourceFormat.ENVELOPE_V3, time, "previous", "hash",
            emptySet(), SyncManager.UnpackedVaultData(listOf(note), setOf("deleted$time"))
        )
        val old = blank.copy(attachments = listOf(image()))
        val newer = blank.copy(attachments = listOf(image(seed = 8)))
        val batch = NotesHistoryBatch()
        batch.add(snapshot(2, newer))
        batch.add(snapshot(1, old))
        assertEquals(listOf(newer), batch.notes())
        assertEquals(setOf("deleted1", "deleted2"), batch.deleted)
    }
}
