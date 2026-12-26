package net.zerotrust.sync

import java.net.URI
import java.time.LocalDate
import org.json.JSONObject

enum class RelayAdmissionStatus(val label: String) {
    UNKNOWN("未验证"), REQUIRED("需要准入密钥"), ACCEPTED("准入通过"), REJECTED("准入失败"), NOT_REQUIRED("无需准入密钥")
}

data class RelayProbeResult(
    val reachable: Boolean,
    val latencyMs: Long,
    val serverVersion: String?,
    val maxVersions: Int?,
    val admissionStatus: RelayAdmissionStatus,
    val httpsVerified: Boolean,
    val message: String,
    val spkiPinConfigured: Boolean = false
)

internal object RelayHealthProbe {
    private val version = Regex("""[0-9]{1,4}(?:\.[0-9]{1,4}){0,2}""")

    suspend fun check(baseUrl: String, namespace: SyncNamespace, key: CharArray?, timeoutMs: Int): RelayProbeResult {
        val start = System.nanoTime()
        var tls = false
        var pinned = false
        fun result(
            message: String,
            admission: RelayAdmissionStatus = RelayAdmissionStatus.UNKNOWN,
            serverVersion: String? = null,
            limit: Int? = null,
            reachable: Boolean = false
        ) = RelayProbeResult(
            reachable, (System.nanoTime() - start) / 1_000_000, serverVersion, limit,
            admission, tls, message, pinned
        )

        val url = try {
            RelayEndpointValidator.resolveScopedEndpoint(baseUrl, namespace) + "/health"
        } catch (_: Exception) {
            return result("地址无效，请填写 HTTPS 同步接口")
        }
        val response = try {
            RelayHttpTransport.executeJsonRequest(
                url, "GET", null, SyncNamespace.DEFAULT_USER_AGENT, null, null, key,
                timeoutMs.coerceIn(250, 15000), maxResponseBytes = 16 * 1024, admissionProbe = true
            )
        } catch (_: SecurityException) {
            return result("已阻止重定向或无效响应")
        } catch (e: Exception) {
            return result(RelayErrors.connection(e).message ?: "无法连接")
        }
        val uri = URI(url)
        tls = uri.scheme.equals("https", true)
        pinned = tls && BuildConfig.HAS_RELAY_PINS && uri.host.equals(BuildConfig.DEFAULT_RELAY_HOST, true) &&
            runCatching { LocalDate.now() <= LocalDate.parse(BuildConfig.RELAY_PIN_EXPIRATION) }.getOrDefault(false)

        val code = response.statusCode
        if (code != 200) {
            val admission = if (code == 401 || code == 403) RelayAdmissionStatus.REJECTED else RelayAdmissionStatus.UNKNOWN
            return result(RelayErrors.status(code), admission, reachable = code == 401 || code == 403 || code == 429)
        }
        return try {
            val json = JSONObject(response.body)
            require(json.getString("status") == "healthy")
            val serverVersion = json.get("version").toString()
            require(version.matches(serverVersion))
            val limit = json.getInt("max_versions_per_vault")
            require(limit > 0)
            val admission = when (json.optString("admission")) {
                "accepted" -> if (key != null && key.isNotEmpty()) RelayAdmissionStatus.ACCEPTED else RelayAdmissionStatus.UNKNOWN
                "required" -> RelayAdmissionStatus.REQUIRED
                "not_required" -> RelayAdmissionStatus.NOT_REQUIRED
                else -> RelayAdmissionStatus.UNKNOWN
            }
            val message = if (admission == RelayAdmissionStatus.UNKNOWN) "节点可达，未返回准入验证结果" else "节点可达"
            result(message, admission, serverVersion, limit, reachable = true)
        } catch (_: Exception) {
            result("响应不是受支持的中继健康信息")
        }
    }
}
