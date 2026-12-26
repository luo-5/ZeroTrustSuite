package net.zerotrust.notes

import android.content.SharedPreferences
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.input.TextFieldValue
import kotlinx.coroutines.runBlocking
import net.zerotrust.notes.sync.NotesBackupImportProcessor
import net.zerotrust.notes.sync.NotesImportOutcome
import net.zerotrust.notes.ui.editor.NoteEditorState
import net.zerotrust.sync.ZeroTrustEnvelopeV3
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.util.Base64

/**
 * 验证 v3.0 编辑器状态机与并发同步闭环：
 * 1. `NoteEditorState` 只读打开、移动光标、切换预览均不标脏 (`hasUnsavedChanges == false`)；撤销回基线恢复洁净状态
 * 2. `.ztnote` 独立口令导入闭环：`PassphraseRequired -> WrongPassphrase -> Completed` + `CharArray` 用后清零
 * 3. 网络请求期间发生本地并发修改时，`commitRemoteMergeLocked` 持 `mutationMutex` 重读最新本地并留存前置快照，绝不覆盖新改笔记
 */
class NoteEditorAndSyncConcurrencyTest {

    internal class MemoryVaultBackend : NotesVaultRepository.VaultCipherBackend {
        override fun readVaultMigrating(file: File, purposeAad: ByteArray): Pair<ByteArray, Boolean> {
            val obj = JSONObject(String(file.readBytes(), Charsets.UTF_8))
            return Base64.getDecoder().decode(obj.getString("data")) to false
        }

        override fun writeVaultV2(file: File, plainBytes: ByteArray, purposeAad: ByteArray) {
            val payload = JSONObject().put("data", Base64.getEncoder().encodeToString(plainBytes)).toString()
            file.writeBytes(payload.toByteArray(Charsets.UTF_8))
        }

        override fun readBioTokenMigrating(file: File, purposeAad: ByteArray): Pair<ByteArray, Boolean> =
            readVaultMigrating(file, purposeAad)

        override fun writeBioTokenV2(file: File, plainBytes: ByteArray, purposeAad: ByteArray) =
            writeVaultV2(file, plainBytes, purposeAad)
    }

    internal class MapPrefs : SharedPreferences {
        private val map = LinkedHashMap<String, Any?>()
        override fun getAll(): MutableMap<String, *> = map.toMutableMap()
        override fun getString(key: String?, defValue: String?): String? = (map[key] as? String) ?: defValue
        @Suppress("UNCHECKED_CAST")
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? =
            (map[key] as? MutableSet<String>)?.toMutableSet() ?: defValues
        override fun getInt(key: String?, defValue: Int): Int = (map[key] as? Int) ?: defValue
        override fun getLong(key: String?, defValue: Long): Long = (map[key] as? Long) ?: defValue
        override fun getFloat(key: String?, defValue: Float): Float = (map[key] as? Float) ?: defValue
        override fun getBoolean(key: String?, defValue: Boolean): Boolean = (map[key] as? Boolean) ?: defValue
        override fun contains(key: String?): Boolean = map.containsKey(key)
        override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor {
            private val pending = LinkedHashMap<String, Any?>()
            private var clearAll = false
            override fun putString(key: String?, value: String?) = apply { if (key != null) pending[key] = value }
            override fun putStringSet(key: String?, values: MutableSet<String>?) = apply { if (key != null) pending[key] = values?.toMutableSet() }
            override fun putInt(key: String?, value: Int) = apply { if (key != null) pending[key] = value }
            override fun putLong(key: String?, value: Long) = apply { if (key != null) pending[key] = value }
            override fun putFloat(key: String?, value: Float) = apply { if (key != null) pending[key] = value }
            override fun putBoolean(key: String?, value: Boolean) = apply { if (key != null) pending[key] = value }
            override fun remove(key: String?) = apply { if (key != null) pending[key] = null }
            override fun clear() = apply { clearAll = true; pending.clear() }
            override fun commit(): Boolean { apply(); return true }
            override fun apply() {
                if (clearAll) map.clear()
                pending.forEach { (k, v) -> if (v == null) map.remove(k) else map[k] = v }
            }
        }
        override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
        override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
    }

    @Test
    fun testNoteEditorReadOnlyOpenCursorPreviewAndUndoRedo() {
        val baseline = SecureNote(id = "ed-1", title = "架构笔记", content = "Line1\nLine2")
        val state = NoteEditorState(baseline)

        assertFalse("仅打开阅读严禁标记为未保存修改", state.hasUnsavedChanges)

        // 移动选区/光标、切换 Markdown 预览均不改文本，不产生脏状态
        state.onContentFieldChange(TextFieldValue(text = "Line1\nLine2", selection = TextRange(0, 5)))
        state.isPreviewMode = true
        state.isPreviewMode = false
        assertFalse(state.hasUnsavedChanges)
        assertFalse(state.canUndo)

        // 执行实际文本编辑 -> 标脏且记录撤销点
        state.onContentFieldChange(TextFieldValue(text = "Line1\nLine2\nLine3", selection = TextRange(17)))
        assertTrue(state.hasUnsavedChanges)
        assertTrue(state.canUndo)

        assertTrue(state.undo())
        assertEquals("Line1\nLine2", state.contentField.text)
        assertFalse("撤销回原始基线后不得触发无意义重写", state.hasUnsavedChanges)
        assertTrue(state.canRedo)

        assertTrue(state.redo())
        assertEquals("Line1\nLine2\nLine3", state.contentField.text)
        assertTrue(state.hasUnsavedChanges)

        // 切换清单模式并验证撤销恢复
        state.toggleChecklistMode()
        assertTrue(state.isChecklist)
        assertEquals(3, state.checklistItems.size)
        assertTrue(state.undo())
        assertFalse(state.isChecklist)

        // 验证 markSaved 同步更新 lastSavedAt
        val savedSnap = state.buildSnapshot(nowMs = 1234567890L)
        state.markSaved(savedSnap)
        assertEquals(1234567890L, state.lastSavedAt)
        assertFalse(state.hasUnsavedChanges)
    }

    @Test
    fun testSingleZtnoteIndependentPassphraseImportLifecycleAndZeroing() = runBlocking {
        val dir = Files.createTempDirectory("zt_notes_ztnote_pass").toFile()
        try {
            val prefs = NotesPreferences(MapPrefs())
            val repo = NotesVaultRepository(
                filesDir = dir,
                cipherBackend = MemoryVaultBackend(),
                preferences = prefs
            )
            // 提前把该单篇记事 ID 加入本地墓碑，验证显式单篇导入时主动解除其墓碑使其可见
            val singleNote = SecureNote(id = "single-99", title = "独立加密分享", content = "Private Secret Body")
            repo.mergeDeletedNoteIds(listOf(singleNote.id))

            val exportPass = "SoloPassphrase!2026".toCharArray()
            val fastKdf = ZeroTrustEnvelopeV3.KdfParams(memoryKb = 1024, iterations = 1, parallelism = 1)
            val ztnoteText = SyncManager.exportSingleNoteEncrypted(
                note = singleNote,
                passphraseChars = exportPass,
                kdfParams = fastKdf
            )

            // 1. 先尝试本机默认同步密钥 -> 解包失败且无显式口令，必须返回 PassphraseRequired 引导弹窗
            val firstAttempt = NotesBackupImportProcessor.tryImportWithKeyProvider(
                repo = repo,
                rawText = ztnoteText,
                explicitPassphrase = null,
                deviceSyncKeyProvider = { "DeviceSyncKey-Different".toCharArray() }
            )
            assertTrue(firstAttempt is NotesImportOutcome.PassphraseRequired)

            // 2. 用户输入错误独立口令 -> 返回 WrongPassphrase，且 CharArray 用后立即抹零
            val wrongPass = "WrongPass".toCharArray()
            val secondAttempt = NotesBackupImportProcessor.tryImportWithKeyProvider(
                repo = repo,
                rawText = ztnoteText,
                explicitPassphrase = wrongPass,
                deviceSyncKeyProvider = { "DeviceSyncKey-Different".toCharArray() }
            )
            assertTrue(secondAttempt is NotesImportOutcome.WrongPassphrase)
            assertTrue(wrongPass.all { it == '\u0000' })

            // 3. 用户输入正确独立口令 -> 解密成功导入，解除墓碑并抹零输入口令
            val correctPass = "SoloPassphrase!2026".toCharArray()
            val thirdAttempt = NotesBackupImportProcessor.tryImportWithKeyProvider(
                repo = repo,
                rawText = ztnoteText,
                explicitPassphrase = correctPass,
                deviceSyncKeyProvider = { "DeviceSyncKey-Different".toCharArray() }
            )
            assertTrue(thirdAttempt is NotesImportOutcome.Completed)
            assertTrue(correctPass.all { it == '\u0000' })
            val loaded = repo.loadNotes()
            assertEquals(1, loaded.size)
            assertEquals("独立加密分享", loaded.first().title)
            assertFalse(singleNote.id in repo.getDeletedNoteIds())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun testConcurrentLocalEditDuringInFlightSyncPreservedWithoutOverwrite() = runBlocking {
        val dir = Files.createTempDirectory("zt_notes_concurrent_sync").toFile()
        try {
            val prefs = NotesPreferences(MapPrefs())
            val repo = NotesVaultRepository(
                filesDir = dir,
                cipherBackend = MemoryVaultBackend(),
                preferences = prefs
            )
            val baseNote = SecureNote(id = "shared-1", title = "共同笔记", content = "V1", updatedAt = 1000L)
            repo.saveNotes(listOf(baseNote))
            repo.saveSyncBaselineHashes(listOf(baseNote))

            // 模拟网络拉取返回期间，本地用户在主线程/协程中并发新增了 local-new 且更新了 shared-1
            val localEditedShared = baseNote.copy(content = "V2-LocalConcurrentEdit", updatedAt = 2000L)
            val localNewNote = SecureNote(id = "local-new", title = "网络期间新建", content = "刚写的内容", updatedAt = 2500L)
            repo.saveNotes(listOf(localEditedShared, localNewNote))

            val remoteOldShared = baseNote.copy(content = "V2-RemoteEdit", updatedAt = 1800L)
            val remoteNewNote = SecureNote(id = "remote-new", title = "云端新记事", content = "FromRemote", updatedAt = 1900L)

            val stage = NotesBackupImportProcessor.commitRemoteMergeLocked(
                repo = repo,
                cleanRemote = listOf(remoteOldShared, remoteNewNote),
                effectiveRemoteDeleted = emptySet(),
                sourceLabel = "云端同步",
                selectedVersionCount = 1,
                offerDeletedRecovery = false,
                commitSyncMetaImmediately = true
            )
            assertTrue(stage is NotesBackupImportProcessor.MergeCommitStage.Merged)

            val merged = repo.loadNotes()
            // 网络期间新增的 local-new 绝不能被同步覆盖丢失；两端同时修改 shared-1 生成冲突副本；云端新笔记保留
            assertTrue("本地并发新建笔记必须保留", merged.any { it.id == "local-new" && it.content == "刚写的内容" })
            assertTrue("本地并发编辑内容必须保留", merged.any { it.id == "shared-1" && it.content == "V2-LocalConcurrentEdit" })
            assertTrue("云端冲突版本必须保留为冲突副本而非静默丢弃", merged.any { it.content == "V2-RemoteEdit" })
            assertTrue("云端新增笔记必须合并落地", merged.any { it.id == "remote-new" })

            // 同时已落盘操作前快照，可一键回退到同步合并前的本地并发状态
            assertTrue(repo.hasPreOpSnapshot())
            val rolledBackCount = repo.restorePreOpSnapshot().getOrThrow()
            assertEquals(2, rolledBackCount)
            assertFalse(repo.loadNotes().any { it.id == "remote-new" })
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun mergeKeepsTombstonesEvenWhenCloudWriteIsStillPending() = runBlocking {
        val dir = Files.createTempDirectory("zt_pending").toFile()
        try {
            val repo = NotesVaultRepository(dir, MemoryVaultBackend(), NotesPreferences(MapPrefs()))
            val note = SecureNote(id = "one", title = "first", content = "original")
            repo.saveNotes(listOf(note))
            repo.saveSyncBaselineHashes(listOf(note))
            NotesBackupImportProcessor.commitRemoteMergeLocked(
                repo, emptyList(), setOf(note.id), "test", 1, false, false
            )
            assertTrue(repo.loadNotes().isEmpty())
            assertEquals(setOf(note.id), repo.getDeletedNoteIds())
            repo.restorePreOpSnapshot().getOrThrow()
            assertEquals(note.id, repo.loadNotes().single().id)
            assertTrue(repo.getDeletedNoteIds().isEmpty())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun lockingDuringKeyReadOrUndoLeavesSessionEmptyAndVaultIntact() = runBlocking {
        val dir = Files.createTempDirectory("zt_lock").toFile()
        try {
            val backend = MemoryVaultBackend()
            val prefs = NotesPreferences(MapPrefs())
            val writer = NotesVaultRepository(dir, backend, prefs)
            writer.saveNotes(listOf(SecureNote(id = "test", title = "test", content = "v1")))
            writer.savePreOpSnapshot().getOrThrow()
            lateinit var reader: NotesVaultRepository
            val pause = object : NotesVaultRepository.VaultCipherBackend by backend {
                override fun readVaultMigrating(file: File, purposeAad: ByteArray): Pair<ByteArray, Boolean> {
                    val result = backend.readVaultMigrating(file, purposeAad)
                    reader.lockVault()
                    return result
                }
            }
            reader = NotesVaultRepository(dir, pause, prefs)
            assertTrue(reader.loadNotes().isEmpty())
            assertFalse(reader.debugHasSessionDek())
            assertFalse(reader.debugHasInMemoryNotes())
            reader = NotesVaultRepository(dir, pause, prefs)
            assertTrue(reader.restorePreOpSnapshot().isFailure)
            assertTrue(reader.isLocked())
            assertFalse(reader.debugHasInMemoryNotes())
            writer.lockVault()
            assertTrue(writer.unlockAndLoadNotes { false }.isEmpty())
            assertTrue(writer.isLocked())
            assertEquals(1, writer.unlockAndLoadNotes().size)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun clearingPendingExportsWipesReplacedAndCurrentPassphrases() {
        val buffer = net.zerotrust.notes.ui.NotesPendingExportBuffer()
        val first = CharArray(8) { 'a' }
        val second = CharArray(8) { 'b' }
        val note = SecureNote(title = "sample", content = "example")
        buffer.setFullBackupPayload(net.zerotrust.notes.ui.PreparedNotesBackup("backup"))
        buffer.setMarkdownExportNote(note)
        buffer.setZtnoteExportTarget(note, first)
        buffer.setZtnoteExportTarget(note, second)
        assertTrue(first.all { it.code == 0 })
        buffer.clearAll()
        assertTrue(second.all { it.code == 0 })
        assertTrue(buffer.consumeZtnoteExportTarget() == null)
        assertTrue(buffer.consumeFullBackupPayload() == null)
        assertTrue(buffer.consumeMarkdownExportNote() == null)
    }

    @Test
    fun startupLockSurvivesRecreationRegardlessOfCredentialAvailability() {
        val backing = MapPrefs()
        val prefs = NotesPreferences(backing)
        assertFalse(prefs.shouldStartLocked())
        prefs.setAppStartupLockEnabled(true)
        assertTrue(NotesPreferences(backing).shouldStartLocked())
    }

    @Test
    fun failedRecoveryKeepsLockAndPreviousDeletionState() = runBlocking {
        val dir = Files.createTempDirectory("zt_recovery").toFile()
        try {
            val backend = object : NotesVaultRepository.VaultCipherBackend by MemoryVaultBackend() {
                override fun writeVaultV2(file: File, plainBytes: ByteArray, purposeAad: ByteArray) {
                    error("storage unavailable")
                }
            }
            val prefs = NotesPreferences(MapPrefs())
            prefs.setStrongBiometricEnabled(true, byteArrayOf(1))
            val repo = NotesVaultRepository(dir, backend, prefs, initiallyLocked = true)
            val note = SecureNote(title = "note", content = "data")
            assertTrue(runCatching { repo.recoverVaultFromLockedState(listOf(note), setOf("other")) }.isFailure)
            assertTrue(repo.isLocked())
            assertTrue(prefs.isStrongBiometricEnabled())
            assertFalse(repo.debugHasInMemoryNotes())
            assertFalse(repo.debugHasSessionDek())
            assertTrue(repo.getDeletedNoteIds().isEmpty())
        } finally {
            dir.deleteRecursively()
        }
    }
}
