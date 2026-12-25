package net.zerotrust.sync

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.InputStream

/**
 * 统一加固版零知识盲存储中继 HTTP 客户端 (v3)
 *
 * 安全加固：
 * 1. 强制 HTTPS（拒绝 userInfo/query/fragment，仅允许回环或 Debug 显式放行的 10.0.2.2 走 HTTP）。
 * 2. 禁止自动跟随 HTTP 3xx 重定向 (instanceFollowRedirects = false)，并对 Location 与异常体严格脱敏截断 (<= 256 字符)。
 * 3. 有界流读取 (MAX_RESPONSE_BYTES = 16 MiB)，在 OOM 发生前立即中止。
 * 4. 严格正则校验 versionId (^v_\d{8}_\d{6}_\d{3}(_\d+)?\z) 并核验 fetch 返回的 returnedVersionId == versionId。
 * 5. 对 User-Agent 与 X-ZT-Relay-Key 校验拒绝 CRLF/控制字符；同步密钥与准入密钥本地 CharArray 副本在 finally 中物理抹零
 *    （注：JDK HttpURLConnection.setRequestProperty 接口本身要求 String 参数，HTTP 请求头瞬态 String 受限于 JDK API）。
 */
object RelayApiClient {

    const val HEADER_VAULT_ID = SyncNamespace.HEADER_VAULT_ID
    const val HEADER_AUTH_TOKEN = SyncNamespace.HEADER_AUTH_TOKEN
    const val HEADER_RELAY_KEY = SyncNamespace.HEADER_RELAY_KEY
    const val KEY_CUSTOM_SERVER_URL = SyncNamespace.KEY_CUSTOM_SERVER_URL

    const val MAX_RESPONSE_BYTES = RelayEndpointValidator.MAX_RESPONSE_BYTES
    val VERSION_ID_REGEX: Regex = RelayEndpointValidator.VERSION_ID_REGEX

    data class RemoteVersionMeta(
        val versionId: String,
        val serverTime: Long,
        val clientTime: Long,
        val sizeBytes: Long
    )

    sealed class PullOutcome {
        data class Success(val packetJson: String) : PullOutcome()
        data object EmptyVault : PullOutcome()
        data class Failure(val error: Exception, val httpCode: Int? = null) : PullOutcome()
    }

    sealed class VersionListOutcome {
        data class Success(
            val totalVersions: Int,
            val maxVersions: Int,
            val versions: List<RemoteVersionMeta>
        ) : VersionListOutcome()
        data class Failure(val error: Exception, val httpCode: Int? = null) : VersionListOutcome()
    }

    sealed class VersionFetchOutcome {
        data class Success(
            val versionId: String,
            val serverTime: Long,
            val clientTime: Long,
            val packetJson: String
        ) : VersionFetchOutcome()
        data object NotFound : VersionFetchOutcome()
        data class Failure(val error: Exception, val httpCode: Int? = null) : VersionFetchOutcome()
    }

    sealed class VersionPushOutcome {
        data class Success(
            val versionId: String,
            val serverTime: Long,
            val clientTime: Long,
            val totalVersions: Int,
            val maxVersions: Int
        ) : VersionPushOutcome()
        data class Failure(val error: Exception, val httpCode: Int? = null) : VersionPushOutcome()
    }

    fun getConfiguredServerUrl(context: Context, prefsName: String, defaultUrl: String): String {
        val prefs = context.applicationContext.getSharedPreferences(prefsName, Context.MODE_PRIVATE)
        val saved = prefs.getString(KEY_CUSTOM_SERVER_URL, null)?.trim()
        return if (!saved.isNullOrEmpty()) saved else defaultUrl
    }

    fun setConfiguredServerUrl(
        context: Context,
        prefsName: String,
        newUrl: String,
        defaultUrl: String
    ): Result<String> {
        val clean = newUrl.trim().trimEnd('/')
        if (clean.isEmpty()) {
            val prefs = context.applicationContext.getSharedPreferences(prefsName, Context.MODE_PRIVATE)
            prefs.edit().remove(KEY_CUSTOM_SERVER_URL).apply()
            return Result.success(defaultUrl)
        }
        return try {
            validateEndpointSecurity(clean)
            val prefs = context.applicationContext.getSharedPreferences(prefsName, Context.MODE_PRIVATE)
            prefs.edit().putString(KEY_CUSTOM_SERVER_URL, clean).apply()
            Result.success(clean)
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    fun validateEndpointSecurity(
        baseUrl: String,
        allowEmulatorHost: Boolean = RelayEndpointValidator.isEmulatorCleartextPermittedByPlatform()
    ) = RelayEndpointValidator.validateEndpointSecurity(baseUrl, allowEmulatorHost)

    fun validateVersionId(versionId: String) = RelayEndpointValidator.validateVersionId(versionId)

    fun resolveVersionEndpoint(
        baseUrl: String,
        namespace: SyncNamespace,
        allowEmulatorHost: Boolean = RelayEndpointValidator.isEmulatorCleartextPermittedByPlatform()
    ): String = RelayEndpointValidator.resolveVersionEndpoint(baseUrl, namespace, allowEmulatorHost)

    fun resolveScopedEndpoint(
        baseUrl: String,
        namespace: SyncNamespace,
        allowEmulatorHost: Boolean = RelayEndpointValidator.isEmulatorCleartextPermittedByPlatform()
    ): String = RelayEndpointValidator.resolveScopedEndpoint(baseUrl, namespace, allowEmulatorHost)

    fun readBoundedUtf8(stream: InputStream, maxBytes: Int = MAX_RESPONSE_BYTES): String =
        RelayEndpointValidator.readBoundedUtf8(stream, maxBytes)

    suspend fun pushPacket(
        serverBaseUrl: String,
        payloadJson: String,
        namespace: SyncNamespace,
        syncKeyChars: CharArray? = null,
        relayAdmissionKey: CharArray? = null,
        userAgent: String = SyncNamespace.DEFAULT_USER_AGENT,
        timeoutMs: Int = 10_000
    ): Result<String> = withContext(Dispatchers.IO) {
        try {
            val endpoint = resolveScopedEndpoint(serverBaseUrl, namespace)
            val response = RelayHttpTransport.executeJsonRequest(
                urlString = "$endpoint/push",
                method = "POST",
                bodyJson = payloadJson,
                userAgent = userAgent,
                namespace = namespace,
                syncKeyChars = syncKeyChars,
                relayAdmissionKey = relayAdmissionKey,
                timeoutMs = timeoutMs
            )
            if (response.statusCode in 200..299) {
                val json = JSONObject(response.body)
                val msg = RelayEndpointValidator.sanitizeErrorSummary(json.optString("message", "全密文同步成功"))
                Result.success(msg.ifEmpty { "全密文同步成功" })
            } else {
                val safeErr = RelayEndpointValidator.sanitizeErrorSummary(response.body)
                Result.failure(Exception("服务器响应异常 (${response.statusCode}): $safeErr"))
            }
        } catch (e: SecurityException) {
            Result.failure(e)
        } catch (e: Exception) {
            Result.failure(Exception("连接同步服务器失败: ${RelayEndpointValidator.sanitizeErrorSummary(e.message)}", e))
        }
    }

    suspend fun pullPacket(
        serverBaseUrl: String,
        namespace: SyncNamespace,
        syncKeyChars: CharArray? = null,
        relayAdmissionKey: CharArray? = null,
        userAgent: String = SyncNamespace.DEFAULT_USER_AGENT,
        timeoutMs: Int = 10_000
    ): PullOutcome = withContext(Dispatchers.IO) {
        try {
            val endpoint = resolveScopedEndpoint(serverBaseUrl, namespace)
            val response = RelayHttpTransport.executeJsonRequest(
                urlString = "$endpoint/pull",
                method = "GET",
                bodyJson = null,
                userAgent = userAgent,
                namespace = namespace,
                syncKeyChars = syncKeyChars,
                relayAdmissionKey = relayAdmissionKey,
                timeoutMs = timeoutMs
            )
            when (response.statusCode) {
                200 -> {
                    val json = JSONObject(response.body)
                    val packet = json.getJSONObject("packet")
                    PullOutcome.Success(packet.toString())
                }
                404 -> PullOutcome.EmptyVault
                else -> PullOutcome.Failure(
                    error = Exception("拉取失败 (${response.statusCode}): ${RelayEndpointValidator.sanitizeErrorSummary(response.body)}"),
                    httpCode = response.statusCode
                )
            }
        } catch (e: SecurityException) {
            PullOutcome.Failure(e)
        } catch (e: Exception) {
            PullOutcome.Failure(Exception("连接同步服务器失败: ${RelayEndpointValidator.sanitizeErrorSummary(e.message)}", e))
        }
    }

    suspend fun pushVersionPacket(
        serverBaseUrl: String,
        payloadJson: String,
        namespace: SyncNamespace,
        syncKeyChars: CharArray? = null,
        relayAdmissionKey: CharArray? = null,
        userAgent: String = SyncNamespace.DEFAULT_USER_AGENT,
        timeoutMs: Int = 15_000
    ): VersionPushOutcome = withContext(Dispatchers.IO) {
        try {
            val endpoint = resolveVersionEndpoint(serverBaseUrl, namespace)
            val response = RelayHttpTransport.executeJsonRequest(
                urlString = endpoint,
                method = "POST",
                bodyJson = payloadJson,
                userAgent = userAgent,
                namespace = namespace,
                syncKeyChars = syncKeyChars,
                relayAdmissionKey = relayAdmissionKey,
                timeoutMs = timeoutMs
            )
            if (response.statusCode in 200..299) {
                val json = JSONObject(response.body)
                val versionId = json.getString("versionId")
                validateVersionId(versionId)
                VersionPushOutcome.Success(
                    versionId = versionId,
                    serverTime = json.optLong("serverTime", System.currentTimeMillis()),
                    clientTime = json.optLong("clientTime", System.currentTimeMillis()),
                    totalVersions = json.optInt("totalVersions", 1),
                    maxVersions = json.optInt("maxVersions", 300)
                )
            } else {
                VersionPushOutcome.Failure(
                    error = Exception("创建版本失败 (${response.statusCode}): ${RelayEndpointValidator.sanitizeErrorSummary(response.body)}"),
                    httpCode = response.statusCode
                )
            }
        } catch (e: SecurityException) {
            VersionPushOutcome.Failure(e)
        } catch (e: Exception) {
            VersionPushOutcome.Failure(Exception("连接同步服务器失败: ${RelayEndpointValidator.sanitizeErrorSummary(e.message)}", e))
        }
    }

    suspend fun listVersions(
        serverBaseUrl: String,
        namespace: SyncNamespace,
        limit: Int = 10,
        syncKeyChars: CharArray? = null,
        relayAdmissionKey: CharArray? = null,
        userAgent: String = SyncNamespace.DEFAULT_USER_AGENT,
        timeoutMs: Int = 10_000
    ): VersionListOutcome = withContext(Dispatchers.IO) {
        try {
            val safeLimit = limit.coerceIn(1, 100)
            val endpoint = resolveVersionEndpoint(serverBaseUrl, namespace)
            val response = RelayHttpTransport.executeJsonRequest(
                urlString = "$endpoint?limit=$safeLimit",
                method = "GET",
                bodyJson = null,
                userAgent = userAgent,
                namespace = namespace,
                syncKeyChars = syncKeyChars,
                relayAdmissionKey = relayAdmissionKey,
                timeoutMs = timeoutMs
            )
            if (response.statusCode == 200) {
                val json = JSONObject(response.body)
                val totalVersions = json.optInt("totalVersions", 0)
                val maxVersions = json.optInt("maxVersions", 300)
                val versionsArray = json.optJSONArray("versions")
                val list = mutableListOf<RemoteVersionMeta>()
                if (versionsArray != null) {
                    for (i in 0 until versionsArray.length()) {
                        val obj = versionsArray.getJSONObject(i)
                        val versionId = obj.getString("versionId")
                        validateVersionId(versionId)
                        list.add(
                            RemoteVersionMeta(
                                versionId = versionId,
                                serverTime = obj.optLong("serverTime", 0L),
                                clientTime = obj.optLong("clientTime", 0L),
                                sizeBytes = obj.optLong("sizeBytes", 0L)
                            )
                        )
                    }
                }
                VersionListOutcome.Success(totalVersions, maxVersions, list)
            } else {
                VersionListOutcome.Failure(
                    error = Exception("获取版本列表失败 (${response.statusCode}): ${RelayEndpointValidator.sanitizeErrorSummary(response.body)}"),
                    httpCode = response.statusCode
                )
            }
        } catch (e: SecurityException) {
            VersionListOutcome.Failure(e)
        } catch (e: Exception) {
            VersionListOutcome.Failure(Exception("连接同步服务器失败: ${RelayEndpointValidator.sanitizeErrorSummary(e.message)}", e))
        }
    }

    suspend fun fetchVersionPacket(
        serverBaseUrl: String,
        versionId: String,
        namespace: SyncNamespace,
        syncKeyChars: CharArray? = null,
        relayAdmissionKey: CharArray? = null,
        userAgent: String = SyncNamespace.DEFAULT_USER_AGENT,
        timeoutMs: Int = 15_000
    ): VersionFetchOutcome = withContext(Dispatchers.IO) {
        try {
            validateVersionId(versionId)
            val endpoint = resolveVersionEndpoint(serverBaseUrl, namespace)
            val response = RelayHttpTransport.executeJsonRequest(
                urlString = "$endpoint/$versionId",
                method = "GET",
                bodyJson = null,
                userAgent = userAgent,
                namespace = namespace,
                syncKeyChars = syncKeyChars,
                relayAdmissionKey = relayAdmissionKey,
                timeoutMs = timeoutMs
            )
            when (response.statusCode) {
                200 -> {
                    val json = JSONObject(response.body)
                    val returnedVersionId = json.optString("versionId", versionId)
                    validateVersionId(returnedVersionId)
                    if (returnedVersionId != versionId) {
                        throw SecurityException(
                            "安全拦截：服务端返回版本标识 (${RelayEndpointValidator.sanitizeErrorSummary(returnedVersionId, 64)}) 与请求 ($versionId) 不一致"
                        )
                    }
                    val packet = json.getJSONObject("packet")
                    VersionFetchOutcome.Success(
                        versionId = returnedVersionId,
                        serverTime = json.optLong("serverTime", 0L),
                        clientTime = json.optLong("clientTime", 0L),
                        packetJson = packet.toString()
                    )
                }
                404 -> VersionFetchOutcome.NotFound
                else -> VersionFetchOutcome.Failure(
                    error = Exception("获取版本详情失败 (${response.statusCode}): ${RelayEndpointValidator.sanitizeErrorSummary(response.body)}"),
                    httpCode = response.statusCode
                )
            }
        } catch (e: SecurityException) {
            VersionFetchOutcome.Failure(e)
        } catch (e: Exception) {
            VersionFetchOutcome.Failure(Exception("连接同步服务器失败: ${RelayEndpointValidator.sanitizeErrorSummary(e.message)}", e))
        }
    }

    suspend fun checkHealth(
        serverBaseUrl: String,
        userAgent: String = SyncNamespace.DEFAULT_USER_AGENT,
        timeoutMs: Int = 6_000
    ): Result<Boolean> = withContext(Dispatchers.IO) {
        try {
            val cleanBase = serverBaseUrl.trim().trimEnd('/')
            validateEndpointSecurity(cleanBase)
            val response = RelayHttpTransport.executeJsonRequest(
                urlString = "$cleanBase/health",
                method = "GET",
                bodyJson = null,
                userAgent = userAgent,
                namespace = null,
                syncKeyChars = null,
                relayAdmissionKey = null,
                timeoutMs = timeoutMs,
                maxResponseBytes = RelayEndpointValidator.MAX_ERROR_BODY_BYTES
            )
            Result.success(response.statusCode in 200..299)
        } catch (_: Exception) {
            Result.success(false)
        }
    }
}
