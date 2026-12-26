package net.zerotrust.authenticator.ui

import android.content.ContentResolver
import android.net.Uri
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.zerotrust.authenticator.AccountStorage
import net.zerotrust.authenticator.EncryptedBackupManager
import net.zerotrust.authenticator.sync.AuthSyncCoordinator

internal class AuthDocumentTransfer(
    private val resolver: ContentResolver,
    private val scope: CoroutineScope,
    private val session: VaultSessionGuard,
    private val storage: AccountStorage,
    private val sync: AuthViewModelSyncDelegate,
    private val coordinator: AuthSyncCoordinator,
    private val feedback: (String) -> Unit
) {
    private val buffer = sync.transfers
    private var exportJob: Job? = null

    fun requestImport(launch: () -> Unit) {
        if (storage.isLocked()) return
        buffer.requestImport()
        try { launch() } catch (_: Exception) {
            buffer.consumeImportRequest()
            feedback("无法打开文件选择器")
        }
    }

    fun importSelected(uri: Uri?) {
        if (!buffer.consumeImportRequest() || uri == null || storage.isLocked()) return
        sync.importDocument(open = { resolver.openInputStream(uri) })
    }

    fun submitPassword(chars: CharArray) = sync.importDocument(password = chars)
    fun dismissPassword() = sync.dismissMigration()

    private fun encryptedBackup(accounts: List<net.zerotrust.authenticator.TotpAccount>): ByteArray {
        val key = coordinator.getSyncKeyStore().getOrCreateKeyChars()
        return try {
            EncryptedBackupManager.exportEncryptedBackup(
                accounts, key, deletedTombstones = storage.securityPrefs.getDeletedTombstones()
            ).toByteArray()
        } finally {
            key.fill('\u0000')
        }
    }

    fun prepareExport(plaintext: Boolean, launch: (String) -> Unit) {
        if (storage.isLocked() || exportJob?.isActive == true) return
        val generation = session.current()
        exportJob = scope.launch {
            var pending: ByteArray? = null
            try {
                val accounts = storage.loadAccounts()
                if (!session.isActive(generation, storage::isLocked)) return@launch
                check(storage.getLastVaultError() == null)
                withContext(Dispatchers.Default) {
                    pending = if (plaintext) AuthTransferBuffer.exportUris(accounts) else encryptedBackup(accounts)
                }
                if (!session.isActive(generation, storage::isLocked)) return@launch
                buffer.prepare(checkNotNull(pending), plaintext)
                pending = null
                val suffix = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
                launch(if (plaintext) "ZeroTrust_URI_$suffix.txt" else "ZeroTrust_Auth_V3_$suffix.ztbak")
            } catch (cancel: CancellationException) {
                throw cancel
            } catch (_: Exception) {
                buffer.consume(plaintext)?.fill(0)
                feedback("无法准备导出，请检查金库和设备存储")
            } finally {
                pending?.fill(0)
            }
        }
    }

    fun saveSelected(uri: Uri?, plaintext: Boolean) {
        val payload = buffer.consume(plaintext) ?: return
        if (uri == null || storage.isLocked()) {
            payload.fill(0)
            return
        }
        val generation = session.current()
        exportJob = scope.launch {
            try {
                withContext(Dispatchers.IO) {
                    resolver.openOutputStream(uri, "wt")?.use { output ->
                        net.zerotrust.crypto.VaultDocumentIo.write(output, payload) {
                            ensureActive()
                            check(session.isActive(generation, storage::isLocked))
                        }
                    } ?: error("无法打开输出文件")
                }
                if (session.isActive(generation, storage::isLocked)) {
                    feedback(if (plaintext) "已导出明文 URI 列表，请妥善保管" else "已导出 V3 加密备份文件 (.ztbak)")
                }
            } catch (cancel: CancellationException) {
                throw cancel
            } catch (_: Exception) {
                feedback("导出失败，请检查目标位置和剩余空间")
            } finally {
                payload.fill(0)
            }
        }.also { it.invokeOnCompletion { payload.fill(0) } }
    }

    fun clear() {
        exportJob?.cancel()
        exportJob = null
        buffer.clear()
    }
}
