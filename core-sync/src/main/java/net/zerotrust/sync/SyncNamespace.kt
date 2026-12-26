package net.zerotrust.sync

/**
 * 跨模块同步命名空间与统一协议常量定义
 */
enum class SyncNamespace(
    val wireValue: String,
    val serverPrefix: String,
    val defaultBaseUrl: String
) {
    AUTHENTICATOR("authenticator", "auth", BuildConfig.DEFAULT_RELAY_BASE_URL),
    SECURE_NOTES("secure-notes", "notes", "${BuildConfig.DEFAULT_RELAY_BASE_URL}/notes");

    companion object {
        const val DEFAULT_USER_AGENT = "ZeroTrustSuite-Android/3.1.0"
        const val KEY_CUSTOM_SERVER_URL = "custom_relay_server_url"
        const val HEADER_VAULT_ID = "X-ZT-Vault-Id"
        const val HEADER_AUTH_TOKEN = "X-ZT-Auth-Token"
        const val HEADER_RELAY_KEY = "X-ZT-Relay-Key"

        fun fromWireValue(value: String): SyncNamespace {
            val normalized = value.trim()
            return entries.firstOrNull { it.wireValue.equals(normalized, ignoreCase = true) }
                ?: throw IllegalArgumentException("Unsupported SyncNamespace: $value")
        }
    }
}
