package net.zerotrust.notes.ui

import android.content.Context
import android.net.Uri
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import net.zerotrust.notes.NotesBackupKeyManager
import net.zerotrust.notes.NotesVaultRepository
import net.zerotrust.notes.SecureNote
import net.zerotrust.notes.SyncManager
import java.util.Arrays

/**
 * 统一 SAF 离线备份与单篇记事 (.ztbak / .ztnote / .md) 导入导出协调器
 * 全部 ContentResolver I/O 与 Argon2id 加解密均在后台调度器执行，绝不阻塞主线程或污染 Composable。
 */
class NotesExportImportCoordinator(
    private val context: Context,
    private val repo: NotesVaultRepository,
    private val keyManager: NotesBackupKeyManager
) {
    private val appContext = context.applicationContext

    suspend fun buildFullBackupPayload(notesSnapshot: List<SecureNote>): Result<String> =
        withContext(Dispatchers.Default) {
            runCatching {
                val keyChars = withContext(Dispatchers.IO) { keyManager.getFixedKeyChars() }
                try {
                    val deleted = withContext(Dispatchers.IO) { repo.getDeletedNoteIds() }
                    SyncManager.exportArmoredBackup(
                        deviceId = "${Build.MANUFACTURER}-${Build.MODEL}".take(48),
                        notes = notesSnapshot,
                        syncKeyChars = keyChars,
                        deletedIds = deleted
                    )
                } finally {
                    Arrays.fill(keyChars, '\u0000')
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
                SyncManager.exportSingleNoteEncrypted(
                    note = note,
                    passphraseChars = passCopy
                )
            }
        } finally {
            Arrays.fill(passCopy, '\u0000')
        }
    }

    suspend fun writeUtf8ToUri(uri: Uri, textContent: String): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                val bytes = textContent.toByteArray(Charsets.UTF_8)
                try {
                    val out = appContext.contentResolver.openOutputStream(uri)
                        ?: error("无法打开目标文件输出流")
                    out.use { os ->
                        os.write(bytes)
                        os.flush()
                    }
                } finally {
                    Arrays.fill(bytes, 0.toByte())
                }
            }
        }

    suspend fun writeSingleNoteMarkdownToUri(uri: Uri, note: SecureNote): Result<Unit> {
        val body = buildMarkdownExportText(note)
        return writeUtf8ToUri(uri, body)
    }

    suspend fun readUtf8FromUri(uri: Uri, maxBytes: Int = 16 * 1024 * 1024): Result<String> =
        withContext(Dispatchers.IO) {
            runCatching {
                val input = appContext.contentResolver.openInputStream(uri)
                    ?: error("无法读取所选文件")
                input.use { stream ->
                    val raw = stream.readBytes()
                    if (raw.size > maxBytes) {
                        error("备份文件体积超过安全上限 (16 MB)")
                    }
                    String(raw, Charsets.UTF_8)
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
