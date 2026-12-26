package net.zerotrust.authenticator

import net.zerotrust.crypto.Base32Codec
import java.net.URLDecoder
import java.util.Locale

/**
 * 工业级 OTP URI 解析引擎 (完整支持 RFC 6238 TOTP 与 RFC 4226 HOTP，零 Android SDK 依赖)
 */
object OtpUriParser {
    private fun hasDecodedBytes(value: String): Boolean =
        net.zerotrust.crypto.SecureBytes.use(Base32Codec.decode(value)) { it.isNotEmpty() }

    fun parseBatch(inputString: String): List<TotpAccount> {
        val trimmed = inputString.trim()
        if (GoogleMigrationParser.isMigrationUri(trimmed)) {
            return GoogleMigrationParser.parse(trimmed)
        }
        val single = parse(trimmed)
        return if (single != null) listOf(single) else emptyList()
    }

    fun parse(inputString: String, strict: Boolean = false): TotpAccount? {
        val trimmed = inputString.trim()
        val lower = trimmed.lowercase(Locale.US)

        val isTotp = lower.startsWith("otpauth://totp/")
        val isHotp = lower.startsWith("otpauth://hotp/")

        if (isTotp || isHotp) {
            return try {
                val afterScheme = trimmed.substring(trimmed.indexOf("://") + 3)
                val slashIdx = afterScheme.indexOf('/')
                if (slashIdx < 0) return null
                val pathAndQuery = afterScheme.substring(slashIdx + 1)

                val (pathPart, queryPart) = if (pathAndQuery.contains('?')) {
                    val qIdx = pathAndQuery.indexOf('?')
                    Pair(pathAndQuery.substring(0, qIdx), pathAndQuery.substring(qIdx + 1))
                } else {
                    Pair(pathAndQuery, "")
                }

                val decodedPath = try {
                    URLDecoder.decode(pathPart.replace("+", "%2B"), "UTF-8")
                } catch (_: Exception) {
                    return null
                }

                var pathIssuer = ""
                var accountName = decodedPath.trim()
                if (decodedPath.contains(':')) {
                    val parts = decodedPath.split(':', limit = 2)
                    pathIssuer = parts[0].trim()
                    accountName = parts[1].trim()
                }

                val params = mutableMapOf<String, String>()
                if (queryPart.isNotEmpty()) {
                    for (pair in queryPart.split('&')) {
                        val eqIdx = pair.indexOf('=')
                        if (eqIdx > 0) {
                            val k = pair.substring(0, eqIdx).trim().lowercase(Locale.US)
                            val v = try {
                                URLDecoder.decode(pair.substring(eqIdx + 1).replace("+", "%2B"), "UTF-8")
                            } catch (_: Exception) {
                                return null
                            }
                            params[k] = v.trim()
                        }
                    }
                }

                val secret = params["secret"]?.trim() ?: return null
                val cleanSecret = Base32Codec.normalize(secret)
                if (cleanSecret.isEmpty() || !hasDecodedBytes(cleanSecret)) return null

                if (strict) {
                    if (cleanSecret.length > 4096 || cleanSecret.length % 8 in setOf(1, 3, 6)) return null
                    if (params["digits"]?.toIntOrNull() !in 6..8 && "digits" in params) return null
                    if (isTotp && "period" in params && params["period"]?.toIntOrNull() !in 5..300) return null
                    if (isHotp && (params["counter"]?.toLongOrNull() ?: -1) < 0L) return null
                }
                val issuer = params["issuer"]?.ifBlank { pathIssuer } ?: pathIssuer
                val rawDigits = params["digits"]?.toIntOrNull() ?: 6
                val digits = rawDigits.coerceIn(6, 8)
                val rawPeriod = params["period"]?.toIntOrNull() ?: 30
                val period = if (rawPeriod <= 0) 30 else rawPeriod.coerceIn(5, 300)
                val counter = (params["counter"]?.toLongOrNull() ?: 0L).coerceAtLeast(0L)
                val algoParam = params["algorithm"]?.uppercase(Locale.US) ?: "SHA1"

                val algorithm = when (algoParam) {
                    "SHA256", "HMACSHA256" -> "HmacSHA256"
                    "SHA512", "HMACSHA512" -> "HmacSHA512"
                    "SHA1", "HMACSHA1", "" -> "HmacSHA1"
                    else -> return null
                }

                TotpAccount(
                    name = accountName.ifBlank { "默认账号" },
                    issuer = issuer.ifBlank { "通用两步验证" },
                    secretKey = cleanSecret,
                    digits = digits,
                    period = period,
                    algorithm = algorithm,
                    otpType = if (isHotp) OtpType.HOTP else OtpType.TOTP,
                    counter = if (isHotp) counter else 0L
                )
            } catch (_: Exception) {
                null
            }
        }

        // 兼容纯 Base32 密钥直接扫码或手动粘贴
        val cleanSecret = Base32Codec.normalize(trimmed)
        return try {
            if (cleanSecret.length >= 8 && hasDecodedBytes(cleanSecret)) {
                TotpAccount(
                    name = "导入账号",
                    issuer = "快速扫码",
                    secretKey = cleanSecret,
                    digits = 6,
                    period = 30,
                    algorithm = "HmacSHA1",
                    otpType = OtpType.TOTP
                )
            } else null
        } catch (_: Exception) {
            null
        }
    }
}
