package net.zerotrust.notes.ui

import net.zerotrust.notes.SecureNote
import net.zerotrust.notes.isExpired
import java.util.Arrays

/** The picker result can arrive before the foreground observer has processed a deadline. */
internal class PreparedNotesBackup(val armored: String, val validUntil: Long = 0)

/**
 * 进程内 SAF 待导出缓冲（绑定 ViewModel 生命周期，跨越配置变更不丢状态，上锁或销毁时物理抹零口令）。
 */
internal class NotesPendingExportBuffer {
    private var importRequested = false

    fun requestImport() { importRequested = true }
    fun consumeImportRequest() = importRequested.also { importRequested = false }

    @Volatile
    private var fullBackupPayload: PreparedNotesBackup? = null

    @Volatile
    private var markdownExportNote: SecureNote? = null

    @Volatile
    private var ztnoteExportTarget: Pair<SecureNote, CharArray>? = null

    fun launchPicker(active: Boolean, launch: () -> Unit): Boolean {
        if (active) {
            try {
                launch()
                return true
            } catch (_: RuntimeException) {
                // No document provider or permission. No result callback will follow.
            }
        }
        clearAll()
        return false
    }

    fun setFullBackupPayload(payload: PreparedNotesBackup) {
        fullBackupPayload = payload
    }

    fun consumeFullBackupPayload(nowMs: Long = System.currentTimeMillis()): PreparedNotesBackup? {
        val current = fullBackupPayload
        fullBackupPayload = null
        return current?.takeUnless { it.validUntil in 1..nowMs }
    }

    fun setMarkdownExportNote(note: SecureNote?) {
        markdownExportNote = note
    }

    fun consumeMarkdownExportNote(): SecureNote? {
        val current = markdownExportNote
        markdownExportNote = null
        return current?.takeUnless { it.isExpired() }
    }

    fun setZtnoteExportTarget(note: SecureNote, passphraseChars: CharArray) {
        clearZtnoteExportTarget()
        ztnoteExportTarget = note to passphraseChars
    }

    fun consumeZtnoteExportTarget(): Pair<SecureNote, CharArray>? {
        val current = ztnoteExportTarget
        ztnoteExportTarget = null
        if (current != null && current.first.isExpired()) {
            Arrays.fill(current.second, '\u0000')
            return null
        }
        return current
    }

    fun discardExpired(ids: Set<String>) {
        fullBackupPayload = null
        if (markdownExportNote?.id in ids) markdownExportNote = null
        if (ztnoteExportTarget?.first?.id in ids) clearZtnoteExportTarget()
    }

    fun clearAll() {
        importRequested = false
        fullBackupPayload = null
        markdownExportNote = null
        clearZtnoteExportTarget()
    }

    private fun clearZtnoteExportTarget() {
        ztnoteExportTarget?.second?.let { Arrays.fill(it, '\u0000') }
        ztnoteExportTarget = null
    }
}
