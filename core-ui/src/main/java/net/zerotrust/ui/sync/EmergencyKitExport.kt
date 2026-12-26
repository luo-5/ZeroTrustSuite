package net.zerotrust.ui.sync

import android.content.ContentResolver
import android.net.Uri
import java.io.OutputStream
import java.time.Instant
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.zerotrust.crypto.SyncKeyStore
import net.zerotrust.sync.RelayProfileStore

/** Own the actual arrays, including during the handoff between rendering and SAF. */
internal class KitBuffers {
    @Volatile var generation: Long = 0
        private set
    private var sync: CharArray? = null
    private var admission: CharArray? = null
    private var pdf: ByteArray? = null

    @Synchronized
    fun clear() {
        generation++
        clearKeys()
        pdf?.fill(0)
        pdf = null
    }

    @Synchronized
    private fun clearKeys() {
        sync?.fill('\u0000')
        admission?.fill('\u0000')
        sync = null
        admission = null
    }

    fun render(ticket: Long, key: CharArray, relayKey: CharArray?, render: () -> ByteArray): ByteArray {
        try {
            synchronized(this) {
                check(generation == ticket && sync == null && pdf == null)
                sync = key
                admission = relayKey
            }
            val output = render()
            synchronized(this) {
                if (generation != ticket) {
                    output.fill(0)
                    throw CancellationException("Export cancelled")
                }
                pdf = output
            }
            return output
        } finally {
            key.fill('\u0000')
            relayKey?.fill('\u0000')
            synchronized(this) {
                if (generation == ticket) clearKeys()
            }
        }
    }

    fun write(ticket: Long, data: ByteArray, output: OutputStream, active: () -> Boolean) {
        try {
            var offset = 0
            while (offset < data.size) {
                if (generation != ticket || !active()) throw CancellationException("Export cancelled")
                val n = minOf(8192, data.size - offset)
                output.write(data, offset, n)
                offset += n
            }
            output.flush()
        } finally {
            data.fill(0)
            synchronized(this) {
                if (pdf === data) pdf = null
            }
        }
    }
}

internal data class KitStatus(val busy: Boolean = false, val message: String? = null)

/** Each app owns this controller in its vault ViewModel. No Activity, Uri or key is saved in state. */
class EmergencyKitExport(
    private val resolver: ContentResolver,
    private val scope: CoroutineScope,
    private val keyStore: SyncKeyStore,
    private val profiles: RelayProfileStore,
    private val isUnlocked: () -> Boolean
) {
    private val buffers = KitBuffers()
    private val state = MutableStateFlow(KitStatus())
    internal val status = state.asStateFlow()
    private var pending: Pair<Long, Boolean>? = null
    private var writing: Job? = null
    internal val generation: Long get() = buffers.generation

    internal fun authorize(ticket: Long, includeAdmission: Boolean): String? {
        if (!isUnlocked() || ticket != generation || state.value.busy) return null
        pending = ticket to includeAdmission
        state.value = KitStatus(busy = true)
        return "ZeroTrust_${profiles.namespace.serverPrefix}_Emergency.pdf"
    }

    internal fun selected(uri: Uri?) {
        val (ticket, include) = pending ?: return
        pending = null
        if (uri == null || ticket != generation || !isUnlocked()) {
            clear()
            return
        }
        writing = scope.launch {
            var result: String? = null
            try {
                withContext(Dispatchers.IO) {
                    check(uri.scheme == ContentResolver.SCHEME_CONTENT && ticket == generation && isUnlocked())
                    val data = render(ticket, include)
                    try {
                        ensureActive()
                        check(ticket == generation && isUnlocked())
                        requireNotNull(resolver.openOutputStream(uri, "wt")).use { output ->
                            buffers.write(ticket, data, output) {
                                ensureActive()
                                isUnlocked()
                            }
                        }
                    } finally {
                        data.fill(0)
                    }
                }
                result = "恢复单已保存。请离线保管并清理多余副本。"
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: KitFormatException) {
                result = "密钥过长或包含控制字符，无法完整排版，请改用加密备份。"
            } catch (_: Exception) {
                result = "恢复单未保存，请检查密钥与目标文件位置，删除未完成的文件。"
            } finally {
                if (ticket == generation) {
                    buffers.clear()
                    state.value = KitStatus(message = result)
                }
            }
        }
    }

    private fun render(ticket: Long, include: Boolean): ByteArray {
        val profile = profiles.profiles().active
        val connection = if (include) profiles.activeConnection() else null
        try {
            if (include) check(connection?.admissionKey != null && connection.baseUrl == profile.baseUrl)
            check(generation == ticket && isUnlocked())
            val key = keyStore.getOrCreateKeyChars()
            return buffers.render(ticket, key, connection?.admissionKey) {
                val meta = KitMetadata.from(profiles.namespace, profile.baseUrl, key, Instant.now())
                EmergencyKitPdf.render(meta, key, connection?.admissionKey, include)
            }
        } finally {
            connection?.close()
        }
    }

    fun clear() {
        pending = null
        buffers.clear()
        writing?.cancel()
        writing = null
        state.value = KitStatus()
    }
}
