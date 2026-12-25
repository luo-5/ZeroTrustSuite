package net.zerotrust.sync

import net.zerotrust.crypto.SyncKeyStore
import java.net.HttpURLConnection
import java.net.URL
import java.util.Arrays

/**
 * 中继底层安全 HTTP 传输层（供 RelayApiClient 内部复用，保持单文件紧凑 <= 420 行）。
 * - 强制禁止自动重定向并脱敏截断 Location；
 * - 校验 Header 防 CRLF/控制字符注入；
 * - 有界流读取（<= 16 MiB / 错误体 <= 64 KiB）；
 * - 同步密钥与准入密钥本地 CharArray 副本在 finally 中物理抹零
 *   （注：HttpURLConnection.setRequestProperty 仅接收 String，瞬态请求头字符串受限于 JDK API）。
 */
internal object RelayHttpTransport {

    data class HttpResponse(
        val statusCode: Int,
        val body: String
    )

    fun executeJsonRequest(
        urlString: String,
        method: String,
        bodyJson: String?,
        userAgent: String,
        namespace: SyncNamespace?,
        syncKeyChars: CharArray?,
        relayAdmissionKey: CharArray?,
        timeoutMs: Int,
        maxResponseBytes: Int = RelayEndpointValidator.MAX_RESPONSE_BYTES
    ): HttpResponse {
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

            if (bodyJson != null) {
                val payloadBytes = bodyJson.toByteArray(Charsets.UTF_8)
                conn.outputStream.use { os -> os.write(payloadBytes) }
            }

            val code = conn.responseCode
            if (code in 300..399) {
                val safeLocation = RelayEndpointValidator.sanitizeErrorSummary(
                    conn.getHeaderField("Location") ?: "<none>"
                )
                throw SecurityException(
                    "安全拦截：已阻断 HTTP $code 重定向至 $safeLocation，防止认证凭据泄露"
                )
            }

            val contentLength = conn.contentLengthLong
            if (contentLength > maxResponseBytes.toLong()) {
                throw SecurityException(
                    "响应声明体积 ($contentLength bytes) 超过安全上限 ($maxResponseBytes bytes)"
                )
            }

            val body = if (code in 200..299) {
                conn.inputStream.use { stream ->
                    RelayEndpointValidator.readBoundedUtf8(stream, maxResponseBytes)
                }
            } else {
                val errStream = conn.errorStream
                if (errStream != null) {
                    errStream.use { stream ->
                        try {
                            RelayEndpointValidator.readBoundedUtf8(stream, RelayEndpointValidator.MAX_ERROR_BODY_BYTES)
                        } catch (_: SecurityException) {
                            "HTTP $code (error body truncated)"
                        }
                    }
                } else {
                    "HTTP $code"
                }
            }

            return HttpResponse(statusCode = code, body = body)
        } finally {
            if (keyCopy != null) Arrays.fill(keyCopy, '\u0000')
            if (admissionCopy != null) Arrays.fill(admissionCopy, '\u0000')
            conn?.disconnect()
        }
    }
}
