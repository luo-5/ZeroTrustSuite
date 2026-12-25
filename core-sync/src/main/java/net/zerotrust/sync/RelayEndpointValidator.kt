package net.zerotrust.sync

import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.URI
import java.util.Locale

/**
 * 中继服务器端点安全校验、Header 防注入、版本 ID 校验、有界流读取与异常文案脱敏工具。
 */
internal object RelayEndpointValidator {

    const val MAX_RESPONSE_BYTES = 16 * 1024 * 1024 // 16 MiB
    const val MAX_ERROR_BODY_BYTES = 64 * 1024      // 64 KiB
    const val MAX_SANITIZED_ERROR_CHARS = 256
    private const val STREAM_BUFFER_SIZE = 8192

    // 使用 \z 严格锚定字符串末尾，防止尾随 \n 绕过正则校验
    val VERSION_ID_REGEX = Regex("^v_\\d{8}_\\d{6}_\\d{3}(_\\d+)?\\z")

    fun validateEndpointSecurity(
        baseUrl: String,
        allowEmulatorHost: Boolean = isEmulatorCleartextPermittedByPlatform()
    ) {
        val trimmed = baseUrl.trim()
        val uri = try {
            URI(trimmed)
        } catch (e: Exception) {
            throw IllegalArgumentException("无效的服务器地址: ${sanitizeErrorSummary(trimmed, 128)}", e)
        }
        val scheme = uri.scheme?.lowercase(Locale.US)
            ?: throw IllegalArgumentException("服务器地址必须包含 https:// 协议前缀")
        val rawHost = uri.host?.lowercase(Locale.US)?.removeSurrounding("[", "]")
            ?: throw IllegalArgumentException("无效的服务器主机名")

        if (uri.rawUserInfo != null) {
            throw SecurityException("安全拦截：服务器地址不允许包含内嵌凭据 (userInfo)")
        }
        if (uri.rawQuery != null) {
            throw SecurityException("安全拦截：服务器根地址不允许包含查询参数 (query)")
        }
        if (uri.rawFragment != null) {
            throw SecurityException("安全拦截：服务器根地址不允许包含片段标识 (fragment)")
        }

        val isLoopbackHost = rawHost == "localhost" || rawHost == "127.0.0.1" || rawHost == "::1"
        val isAllowedHttpHost = isLoopbackHost || (allowEmulatorHost && rawHost == "10.0.2.2")
        if (scheme != "https" && !(scheme == "http" && isAllowedHttpHost)) {
            throw SecurityException(
                "安全拦截：仅本地回环或 Debug 显式放行的模拟器地址可使用 HTTP，公网服务器必须使用 HTTPS (${sanitizeErrorSummary(trimmed, 128)})"
            )
        }
    }

    fun validateVersionId(versionId: String) {
        if (!VERSION_ID_REGEX.matches(versionId)) {
            throw SecurityException("安全拦截：非法的版本标识符格式 (${sanitizeErrorSummary(versionId, 64)})")
        }
    }

    fun validateHeaderValue(headerName: String, value: CharSequence) {
        for (i in 0 until value.length) {
            val c = value[i]
            if (c == '\r' || c == '\n' || c.code < 0x20 || c.code == 0x7F) {
                throw SecurityException("安全拦截：HTTP Header '$headerName' 包含非法控制或换行字符")
            }
        }
    }

    fun validateHeaderChars(headerName: String, value: CharArray) {
        for (c in value) {
            if (c == '\r' || c == '\n' || c.code < 0x20 || c.code == 0x7F) {
                throw SecurityException("安全拦截：HTTP Header '$headerName' 包含非法控制或换行字符")
            }
        }
    }

    fun sanitizeErrorSummary(raw: String?, maxChars: Int = MAX_SANITIZED_ERROR_CHARS): String {
        if (raw.isNullOrEmpty()) return ""
        val sb = StringBuilder(minOf(raw.length, maxChars))
        var prevSpace = false
        var truncated = false
        for (i in raw.indices) {
            val c = raw[i]
            val cleaned = if (c.code < 0x20 || c.code == 0x7F) ' ' else c
            if (cleaned == ' ') {
                if (sb.isNotEmpty() && !prevSpace) {
                    if (sb.length >= maxChars) {
                        truncated = true
                        break
                    }
                    sb.append(' ')
                    prevSpace = true
                }
            } else {
                if (sb.length >= maxChars) {
                    truncated = true
                    break
                }
                sb.append(cleaned)
                prevSpace = false
            }
        }
        val trimmed = sb.toString().trim()
        return if (truncated && maxChars >= 3) {
            if (trimmed.length > maxChars - 3) trimmed.substring(0, maxChars - 3) + "..." else "$trimmed..."
        } else {
            trimmed
        }
    }

    fun resolveVersionEndpoint(
        baseUrl: String,
        namespace: SyncNamespace,
        allowEmulatorHost: Boolean = isEmulatorCleartextPermittedByPlatform()
    ): String {
        val clean = baseUrl.trim().trimEnd('/')
        validateEndpointSecurity(clean, allowEmulatorHost)
        val root = when {
            clean.endsWith("/notes") -> clean.removeSuffix("/notes")
            clean.endsWith("/auth") -> clean.removeSuffix("/auth")
            else -> clean
        }
        return when (namespace) {
            SyncNamespace.SECURE_NOTES -> "$root/v2/notes/versions"
            SyncNamespace.AUTHENTICATOR -> "$root/v2/versions"
        }
    }

    fun resolveScopedEndpoint(
        baseUrl: String,
        namespace: SyncNamespace,
        allowEmulatorHost: Boolean = isEmulatorCleartextPermittedByPlatform()
    ): String {
        val clean = baseUrl.trim().trimEnd('/')
        validateEndpointSecurity(clean, allowEmulatorHost)
        return when (namespace) {
            SyncNamespace.SECURE_NOTES -> when {
                clean.endsWith("/notes") -> clean
                clean.endsWith("/auth") -> "${clean.removeSuffix("/auth")}/notes"
                else -> "$clean/notes"
            }
            SyncNamespace.AUTHENTICATOR -> when {
                clean.endsWith("/notes") -> clean.removeSuffix("/notes")
                clean.endsWith("/auth") -> clean.removeSuffix("/auth")
                else -> clean
            }
        }
    }

    fun readBoundedUtf8(stream: InputStream, maxBytes: Int = MAX_RESPONSE_BYTES): String {
        require(maxBytes > 0) { "maxBytes must be positive" }
        val out = ByteArrayOutputStream()
        val buf = ByteArray(STREAM_BUFFER_SIZE)
        var total = 0L
        while (true) {
            val n = stream.read(buf)
            if (n < 0) break
            if (n == 0) continue
            total += n
            if (total > maxBytes.toLong()) {
                throw SecurityException("响应体积超过安全上限 ($maxBytes bytes)，已中止读取")
            }
            out.write(buf, 0, n)
        }
        return out.toString(Charsets.UTF_8.name())
    }

    fun isEmulatorCleartextPermittedByPlatform(): Boolean {
        return try {
            android.security.NetworkSecurityPolicy.getInstance().isCleartextTrafficPermitted("10.0.2.2")
        } catch (_: Throwable) {
            false
        }
    }
}
