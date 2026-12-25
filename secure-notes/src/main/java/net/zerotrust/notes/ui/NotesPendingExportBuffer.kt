package net.zerotrust.notes.ui

import net.zerotrust.notes.SecureNote
import java.util.Arrays

/**
 * 进程内 SAF 待导出缓冲（绑定 ViewModel 生命周期，跨越配置变更不丢状态，上锁或销毁时物理抹零口令）。
 */
internal class NotesPendingExportBuffer {
    @Volatile
    private var fullBackupPayload: String? = null

    @Volatile
    private var markdownExportNote: SecureNote? = null

    @Volatile
    private var ztnoteExportTarget: Pair<SecureNote, CharArray>? = null

    fun setFullBackupPayload(payload: String?) {
        fullBackupPayload = payload
    }

    fun consumeFullBackupPayload(): String? {
        val current = fullBackupPayload
        fullBackupPayload = null
        return current
    }

    fun setMarkdownExportNote(note: SecureNote?) {
        markdownExportNote = note
    }

    fun consumeMarkdownExportNote(): SecureNote? {
        val current = markdownExportNote
        markdownExportNote = null
        return current
    }

    fun setZtnoteExportTarget(note: SecureNote, passphraseChars: CharArray) {
        clearZtnoteExportTarget()
        ztnoteExportTarget = note to passphraseChars
    }

    fun consumeZtnoteExportTarget(): Pair<SecureNote, CharArray>? {
        val current = ztnoteExportTarget
        ztnoteExportTarget = null
        return current
    }

    fun clearAll() {
        fullBackupPayload = null
        markdownExportNote = null
        clearZtnoteExportTarget()
    }

    private fun clearZtnoteExportTarget() {
        ztnoteExportTarget?.second?.let { Arrays.fill(it, '\u0000') }
        ztnoteExportTarget = null
    }
}
