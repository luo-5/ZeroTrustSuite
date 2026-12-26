package net.zerotrust.sync

import net.zerotrust.crypto.SyncKeyStore
import java.net.HttpURLConnection
import java.net.URL
import java.util.Arrays
import kotlin.coroutines.EmptyCoroutineContext
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.suspendCancellableCoroutine

/**
 * 中继底层安全 HTTP 传输层（供 RelayApiClient 内部复用，保持单文件紧凑 <= 420 行）。
 * - 强制禁止自动重定向，不回显 Location；
 * - 校验 Header 防 CRLF/控制字符注入；
 * - 有界流读取（<= 16 MiB / 直接关闭错误流）；
 * - 同步密钥与准入密钥本地 CharArray 副本在 finally 中物理抹零
 *   （注：HttpURLConnection.setRequestProperty 仅接收 String，瞬态请求头字符串受限于 JDK API）。
 */
internal object RelayHttpTransport {

    data class HttpResponse(
        val statusCode: Int,
        val body: String
    )

    suspend fun executeJsonRequest(
        urlString: String,
        method: String,
        bodyJson: String?,
        userAgent: String,
        namespace: SyncNamespace?,
        syncKeyChars: CharArray?,
        relayAdmissionKey: CharArray?,
        timeoutMs: Int,
        maxResponseBytes: Int = RelayEndpointValidator.MAX_RESPONSE_BYTES,
        admissionProbe: Boolean = false
    ): HttpResponse {
        currentCoroutineContext().ensureActive()
        RelayEndpointValidator.validateHeaderValue("User-Agent", userAgent)
        var conn: HttpURLConnection? = null
        val keyCopy = syncKeyChars?.clone()
        val admissionCopy = relayAdmissionKey?.clone()
        try {
            if (admissionCopy != null && admissionCopy.isNotEmpty()) {
                RelayEndpointValidator.validateHeaderChars(SyncNamespace.HEADER_RELAY_KEY, admissionCopy)
            }
            val url = URL(urlString)
            conn = (url.openConnection() as HttpURLConnection).apply {
                requestMethod = method
                instanceFollowRedirects = false
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                setRequestProperty("User-Agent", userAgent)
                if (admissionProbe) {
                    require(keyCopy == null && bodyJson == null && method == "GET")
                    useCaches = false
                    setRequestProperty("X-ZT-Probe", "admission")
                }
                if (bodyJson != null) {
                    doOutput = true
                    setRequestProperty("Content-Type", "application/json; charset=utf-8")
                }
                if (namespace != null && keyCopy != null && keyCopy.isNotEmpty()) {
                    setRequestProperty(
                        SyncNamespace.HEADER_VAULT_ID,
                        SyncKeyStore.deriveVaultId(keyCopy, namespace.wireValue)
                    )
                    setRequestProperty(
                        SyncNamespace.HEADER_AUTH_TOKEN,
                        SyncKeyStore.deriveAuthToken(keyCopy, namespace.wireValue)
                    )
                }
                if (admissionCopy != null && admissionCopy.isNotEmpty()) {
                    setRequestProperty(SyncNamespace.HEADER_RELAY_KEY, String(admissionCopy))
                }
            }

            keyCopy?.fill('\u0000')
            admissionCopy?.fill('\u0000')
            val live = conn
            return suspendCancellableCoroutine { request ->
                request.invokeOnCancellation {
                    // Some platform disconnect implementations block. Keep the lock callback fast.
                    Dispatchers.IO.dispatch(EmptyCoroutineContext) { runCatching { live.disconnect() } }
                }
                request.resumeWith(runCatching {
                    exchange(live, bodyJson, maxResponseBytes) {
                        if (!request.isActive) throw CancellationException("Relay operation cancelled")
                    }
                })
            }
        } finally {
            if (keyCopy != null) Arrays.fill(keyCopy, '\u0000')
            if (admissionCopy != null) Arrays.fill(admissionCopy, '\u0000')
            conn?.disconnect()
        }
    }

    private fun exchange(
        conn: HttpURLConnection,
        bodyJson: String?,
        maxResponseBytes: Int,
        checkActive: () -> Unit
    ): HttpResponse {
        checkActive()
        if (bodyJson != null) {
            val payloadBytes = bodyJson.toByteArray(Charsets.UTF_8)
            try {
                conn.outputStream.use { os ->
                    var offset = 0
                    while (offset < payloadBytes.size) {
                        checkActive()
                        val length = minOf(8192, payloadBytes.size - offset)
                        os.write(payloadBytes, offset, length)
                        offset += length
                    }
                }
            } finally {
                payloadBytes.fill(0)
            }
        }

        checkActive()
        val code = conn.responseCode
        checkActive()
        if (code !in 200..299) {
            conn.errorStream?.close()
            if (code in 300..399) throw SecurityException(RelayErrors.status(code))
            return HttpResponse(code, "")
        }
        val body = conn.inputStream.use { stream ->
            if (conn.contentLengthLong > maxResponseBytes.toLong()) {
                throw SecurityException("中继响应超过大小上限")
            }
            RelayEndpointValidator.readBoundedUtf8(stream, maxResponseBytes)
        }
        return HttpResponse(statusCode = code, body = body)
    }
}
