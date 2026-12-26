package net.zerotrust.authenticator

import androidx.compose.runtime.Immutable
import org.json.JSONObject
import java.net.URLEncoder
import java.security.MessageDigest
import java.util.Locale
import java.util.UUID

enum class OtpType {
    TOTP,
    HOTP;

    companion object {
        fun fromString(raw: String?): OtpType {
            return if (raw.equals("HOTP", ignoreCase = true)) HOTP else TOTP
        }
    }
}

@Immutable
data class TotpAccount(
    val id: String = UUID.randomUUID().toString(),
    val name: String,
    val issuer: String,
    val secretKey: String,
    val digits: Int = 6,
    val period: Int = 30,
    val algorithm: String = "HmacSHA1",
    val otpType: OtpType = OtpType.TOTP,
    val counter: Long = 0L,
    val isPinned: Boolean = false,
    val updatedAt: Long = System.currentTimeMillis(),
    val tags: List<String> = emptyList(),
    val isTrashed: Boolean = false,
    val trashedAt: Long = 0L
) {
    /**
     * 归一化唯一指纹（仅限进程内内存去重比对，严禁明文落盘至未加密文件或外层 JSON）
     */
    fun normalizedFingerprint(): String {
        val cleanSecret = secretKey.trim().replace(" ", "").replace("-", "").trimEnd('=').uppercase(Locale.US)
        val cleanIssuer = issuer.trim().lowercase(Locale.US)
        val cleanName = name.trim().lowercase(Locale.US)
        return "$cleanIssuer|$cleanName|$cleanSecret|${otpType.name}"
    }

    /**
     * 兼容旧版未带 otpType 后缀的归一化指纹（用于迁移历史墓碑）
     */
    fun legacyNormalizedFingerprint(): String {
        val cleanSecret = secretKey.trim().replace(" ", "").replace("-", "").trimEnd('=').uppercase(Locale.US)
        val cleanIssuer = issuer.trim().lowercase(Locale.US)
        val cleanName = name.trim().lowercase(Locale.US)
        return "$cleanIssuer|$cleanName|$cleanSecret"
    }

    /**
     * 单向不可逆删除墓碑指纹（SHA-256），彻底杜绝已删账号泄露服务商、用户名或 Base32 密钥
     */
    fun tombstoneFingerprintHash(): String = hashTombstoneValue("fp:${normalizedFingerprint()}")

    fun tombstoneLegacyFingerprintHash(): String = hashTombstoneValue("fp:${legacyNormalizedFingerprint()}")

    fun tombstoneIdHash(): String = hashTombstoneValue("id:$id")

    /**
     * 生成标准 RFC otpauth:// URI（支持 TOTP 与 HOTP），用于本地生成二维码跨设备迁移
     */
    fun toOtpAuthUri(): String {
        val cleanIssuer = issuer.trim().ifBlank { "ZeroTrust" }
        val cleanName = name.trim().ifBlank { "Account" }
        val label = URLEncoder.encode("$cleanIssuer:$cleanName", "UTF-8").replace("+", "%20")
        val encodedIssuer = URLEncoder.encode(cleanIssuer, "UTF-8").replace("+", "%20")
        val algoShort = when (algorithm.uppercase(Locale.US)) {
            "HMACSHA256", "SHA256" -> "SHA256"
            "HMACSHA512", "SHA512" -> "SHA512"
            else -> "SHA1"
        }
        val safeDigits = digits.coerceIn(6, 8)
        return if (otpType == OtpType.HOTP) {
            "otpauth://hotp/$label?secret=$secretKey&issuer=$encodedIssuer&algorithm=$algoShort&digits=$safeDigits&counter=$counter"
        } else {
            val safePeriod = period.coerceIn(5, 300)
            "otpauth://totp/$label?secret=$secretKey&issuer=$encodedIssuer&algorithm=$algoShort&digits=$safeDigits&period=$safePeriod"
        }
    }

    fun toJson(): JSONObject {
        return JSONObject().apply {
            put("id", id)
            put("name", name)
            put("issuer", issuer)
            put("secretKey", secretKey)
            put("digits", digits.coerceIn(6, 8))
            put("period", period.coerceIn(5, 300))
            put("algorithm", algorithm)
            put("otpType", otpType.name)
            put("counter", counter)
            put("isPinned", isPinned)
            put("updatedAt", updatedAt)
            if (tags.isNotEmpty()) put("tags", org.json.JSONArray(AccountPolicy.normalizeTags(tags)))
            if (isTrashed) {
                put("isTrashed", true)
                put("trashedAt", trashedAt.takeIf { it > 0 } ?: updatedAt)
            }
        }
    }

    companion object {
        private const val TOMBSTONE_HASH_PREFIX = "sha256:"

        fun isHashedTombstone(token: String): Boolean = token.startsWith(TOMBSTONE_HASH_PREFIX)

        fun hashTombstoneValue(raw: String): String {
            val digest = MessageDigest.getInstance("SHA-256")
                .digest(("ZT_AUTH_TOMBSTONE_V2:$raw").toByteArray(Charsets.UTF_8))
            return TOMBSTONE_HASH_PREFIX + digest.joinToString("") { "%02x".format(it) }
        }

        /**
         * 将旧版遗留墓碑（裸 UUID 或含 `|` 的裸指纹）归一化升级为不可逆 SHA-256 墓碑令牌
         */
        fun normalizeTombstoneToken(token: String): String {
            val trimmed = token.trim()
            if (trimmed.isEmpty()) return ""
            if (isHashedTombstone(trimmed)) return trimmed
            return if (trimmed.contains('|')) {
                hashTombstoneValue("fp:$trimmed")
            } else {
                hashTombstoneValue("id:$trimmed")
            }
        }

        fun fromJson(json: JSONObject): TotpAccount {
            val modified = json.optLong("updatedAt", System.currentTimeMillis())
            val trashed = json.optBoolean("isTrashed", false)
            val deleted = json.optLong("trashedAt", 0L).takeIf { it > 0 }
                ?: modified.takeIf { it > 0 } ?: System.currentTimeMillis()
            val tags = json.optJSONArray("tags")?.let { values ->
                AccountPolicy.normalizeTags((0 until values.length()).mapNotNull { values.opt(it) as? String })
            }.orEmpty()
            val parsedDigits = json.optInt("digits", 6).coerceIn(6, 8)
            val parsedPeriod = json.optInt("period", 30).let { if (it <= 0) 30 else it.coerceIn(5, 300) }
            return TotpAccount(
                id = json.optString("id", UUID.randomUUID().toString()),
                name = json.getString("name"),
                issuer = json.optString("issuer", ""),
                secretKey = json.getString("secretKey"),
                digits = parsedDigits,
                period = parsedPeriod,
                algorithm = json.optString("algorithm", "HmacSHA1"),
                otpType = OtpType.fromString(json.optString("otpType", "TOTP")),
                counter = json.optLong("counter", 0L).coerceAtLeast(0L),
                isPinned = json.optBoolean("isPinned", false),
                updatedAt = modified, tags = tags, isTrashed = trashed, trashedAt = if (trashed) deleted else 0L
            )
        }
    }
}
