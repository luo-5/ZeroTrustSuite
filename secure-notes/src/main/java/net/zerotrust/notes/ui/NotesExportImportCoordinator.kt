package net.zerotrust.notes.ui

import android.content.Context
import android.net.Uri
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.ensureActive
import net.zerotrust.crypto.SecureBytes
import net.zerotrust.crypto.VaultDocumentIo
import net.zerotrust.notes.NoteExpiry
import net.zerotrust.notes.NotesBackupKeyManager
import net.zerotrust.notes.NotesVaultRepository
import net.zerotrust.notes.SecureNote
import net.zerotrust.notes.isExpired
import net.zerotrust.notes.SyncManager
import java.util.Arrays

/**
 * 统一 SAF 离线备份与单篇记事 (.ztbak / .ztnote / .md) 导入导出协调器
 * 全部 ContentResolver I/O 与 Argon2id 加解密均在后台调度器执行，绝不阻塞主线程或污染 Composable。
 */
class NotesExportImportCoordinator(
    private val context: Context,
    private val repo: NotesVaultRepository,
    private val keyManager: NotesBackupKeyManager,
    private val sessionCheck: () -> (() -> Boolean)
) {
    private val appContext = context.applicationContext

    internal suspend fun buildFullBackupPayload(): Result<PreparedNotesBackup> {
        val active = sessionCheck()
        return withContext(Dispatchers.IO) {
            runCatching {
                val current = repo.snapshotForTransfer()
                check(active()) { "金库已锁定" }
                val validUntil = NoteExpiry.earliest(current.notes)
                val keyChars = keyManager.getFixedKeyChars()
                try {
                    val armored = SyncManager.exportArmoredBackup(
                        deviceId = "${Build.MANUFACTURER}-${Build.MODEL}".take(48),
                        notes = current.notes, syncKeyChars = keyChars,
                        deletedIds = current.deletedIds, expiredIds = current.expiredIds
                    )
                    check(active() && validUntil !in 1..repo.clock()) { "金库已锁定或有记事到期，请重新导出" }
                    PreparedNotesBackup(armored, validUntil)
                } finally {
                    Arrays.fill(keyChars, '\u0000')
                }
            }
        }
    }

    suspend fun buildSingleNoteEncryptedPayload(
        note: SecureNote,
        passphraseChars: CharArray
    ): Result<String> = withContext(Dispatchers.Default) {
        val passCopy = passphraseChars.clone()
        Arrays.fill(passphraseChars, '\u0000')
        try {
            runCatching {
                check(!repo.isLocked() && !note.isExpired() && note.id !in repo.getExpiredNoteIds()) { "无法导出到期或已锁定的内容" }
                SyncManager.exportSingleNoteEncrypted(
                    note = note,
                    passphraseChars = passCopy
                )
            }
        } finally {
            Arrays.fill(passCopy, '\u0000')
        }
    }

    suspend fun writeUtf8ToUri(
        uri: Uri, textContent: String, note: SecureNote? = null, validUntil: Long = note?.expiresAt ?: 0
    ): Result<Unit> {
        val active = sessionCheck()
        return withContext(Dispatchers.IO) {
            runCatching {
                val ensureReady = {
                    ensureActive()
                    check(active() && validUntil !in 1..repo.clock()) { "记事已到期或金库已锁定" }
                }
                ensureReady()
                check(note == null || note.id !in repo.getExpiredNoteIds()) { "记事已到期" }
                SecureBytes.use(textContent.toByteArray(Charsets.UTF_8)) { bytes ->
                    val out = appContext.contentResolver.openOutputStream(uri, "wt")
                        ?: error("无法打开目标文件输出流")
                    out.use { VaultDocumentIo.write(it, bytes, ensureReady) }
                }
            }
        }
    }

    suspend fun writeSingleNoteMarkdownToUri(uri: Uri, note: SecureNote): Result<Unit> {
        if (repo.isLocked() || note.isExpired() || note.id in repo.getExpiredNoteIds()) {
            return Result.failure(IllegalStateException("无法导出到期或已锁定的内容"))
        }
        return writeUtf8ToUri(uri, buildMarkdownExportText(note), note)
    }

    suspend fun readUtf8FromUri(uri: Uri, maxBytes: Int = 16 * 1024 * 1024): Result<String> {
        val active = sessionCheck()
        return withContext(Dispatchers.IO) {
            runCatching {
                check(active())
                val input = appContext.contentResolver.openInputStream(uri) ?: error("无法读取所选文件")
                input.use { stream ->
                    val bytes = VaultDocumentIo.read(stream, maxBytes) {
                        ensureActive()
                        check(active())
                    }
                    SecureBytes.use(bytes) { it.decodeToString(throwOnInvalidSequence = true) }
                }
            }
        }
    }

    companion object {
        fun buildMarkdownExportText(note: SecureNote): String {
            return if (note.title.isNotBlank()) {
                "# ${note.title}\n\n${note.resolvedPlainText()}"
            } else {
                note.resolvedPlainText()
            }
        }

        fun sanitizeFilename(rawTitle: String, ext: String): String {
            val safeBase = rawTitle
                .trim()
                .ifBlank { "secure-note-${System.currentTimeMillis()}" }
                .replace(Regex("[\\\\/:*?\"<>|\\s]+"), "_")
                .trim('_')
                .take(36)
                .ifBlank { "secure-note" }
            return "$safeBase.$ext"
        }
    }
}
