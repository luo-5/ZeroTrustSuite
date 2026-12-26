package net.zerotrust.authenticator.migration

import java.util.Locale
import net.zerotrust.authenticator.OtpType
import net.zerotrust.authenticator.OtpUriParser
import net.zerotrust.authenticator.TotpAccount
import net.zerotrust.crypto.Base32Codec
import net.zerotrust.crypto.SecureBytes
import net.zerotrust.sync.BoundedJson
import org.json.JSONArray
import org.json.JSONObject

enum class TokenFormat(val title: String) {
    AEGIS("Aegis"), TWO_FAS("2FAS"), URI("Ente / 标准 URI")
}

sealed interface MigrationDocument {
    data object NativeBackup : MigrationDocument
    data class PasswordRequired(val format: TokenFormat) : MigrationDocument
    data class Parsed(val format: TokenFormat, val accounts: List<TotpAccount>, val invalid: Int) : MigrationDocument
    data class Invalid(val message: String) : MigrationDocument
}

/** Local file format detection is independent of file extensions and provider MIME types. */
object TokenMigration {
    const val MAX_BYTES = 16 * 1024 * 1024
    private const val MAX_ENTRIES = 10_000

    fun decode(input: ByteArray, password: CharArray? = null): MigrationDocument {
        return try {
            require(input.size in 1..MAX_BYTES)
            val text = input.decodeToString(throwOnInvalidSequence = true).trim().removePrefix("\uFEFF").trim()
            if (text.startsWith("-----BEGIN ")) return MigrationDocument.NativeBackup
            if (!text.startsWith("{")) return parseUris(text)
            val root = JSONObject(BoundedJson.checkJsonDepth(text))
            when {
                root.optString("magic").startsWith("ZT_") -> MigrationDocument.NativeBackup
                root.optJSONObject("db") != null -> parseRows(root.getJSONObject("db").getJSONArray("entries"), TokenFormat.AEGIS)
                root.opt("db") is String && root.has("header") -> {
                    if (password == null) return MigrationDocument.PasswordRequired(TokenFormat.AEGIS)
                    SecureBytes.use(EncryptedTokenFiles.openAegis(root, password)) {
                        val db = JSONObject(BoundedJson.checkJsonDepth(it.decodeToString(throwOnInvalidSequence = true)))
                        parseRows(db.getJSONArray("entries"), TokenFormat.AEGIS)
                    }
                }
                !root.isNull("servicesEncrypted") && root.optString("servicesEncrypted").isNotBlank() -> {
                    if (password == null) return MigrationDocument.PasswordRequired(TokenFormat.TWO_FAS)
                    SecureBytes.use(EncryptedTokenFiles.openTwoFas(root.getString("servicesEncrypted"), password)) {
                        val services = BoundedJson.checkJsonDepth(it.decodeToString(throwOnInvalidSequence = true))
                        parseRows(JSONArray(services), TokenFormat.TWO_FAS)
                    }
                }
                root.has("services") -> parseRows(root.getJSONArray("services"), TokenFormat.TWO_FAS)
                else -> MigrationDocument.Invalid("不支持的文件格式，请选择 .ztbak、Aegis、2FAS 或标准 URI 列表")
            }
        } catch (_: Exception) {
            MigrationDocument.Invalid(if (password == null) "文件格式错误、内容不完整或超出限制" else "口令错误或加密备份不可读")
        } finally {
            password?.fill('\u0000')
        }
    }

    private fun parseUris(text: String): MigrationDocument {
        val accounts = mutableListOf<TotpAccount>()
        var invalid = 0
        for (raw in text.lineSequence()) {
            val line = raw.trim()
            if (line.isEmpty() || line.startsWith('#')) continue
            require(accounts.size + invalid < MAX_ENTRIES)
            val account = if (line.length <= 16384 && line.startsWith("otpauth://", ignoreCase = true)) {
                OtpUriParser.parse(line, strict = true)
            } else null
            if (account == null) invalid++ else accounts.add(account)
        }
        return if (accounts.isEmpty()) MigrationDocument.Invalid("未找到有效的标准 URI，已跳过 $invalid 条")
        else MigrationDocument.Parsed(TokenFormat.URI, accounts, invalid)
    }

    private fun parseRows(rows: JSONArray, format: TokenFormat): MigrationDocument.Parsed {
        require(rows.length() <= MAX_ENTRIES)
        val accounts = mutableListOf<TotpAccount>()
        for (i in 0 until rows.length()) {
            try {
                accounts.add(parseAccount(rows.getJSONObject(i), format))
            } catch (_: Exception) {
                // Never include a JSON value or parser exception in a report.
            }
        }
        return MigrationDocument.Parsed(format, accounts, rows.length() - accounts.size)
    }

    private fun parseAccount(row: JSONObject, format: TokenFormat): TotpAccount {
        val aegis = format == TokenFormat.AEGIS
        val info = if (aegis) row.getJSONObject("info") else row.optJSONObject("otp") ?: row
        fun value(field: String, fallback: String = ""): String {
            val source = if (!info.isNull(field)) info else row
            return if (!source.isNull(field)) source.get(field).toString().trim() else fallback
        }
        val type = if (aegis) row.getString("type") else value("tokenType", "TOTP")
        val otpType = OtpType.valueOf(type.uppercase(Locale.ROOT))
        val algorithm = when (value(if (aegis) "algo" else "algorithm", "SHA1").uppercase(Locale.ROOT).replace("-", "")) {
            "SHA1", "HMACSHA1" -> "HmacSHA1"
            "SHA256", "HMACSHA256" -> "HmacSHA256"
            "SHA512", "HMACSHA512" -> "HmacSHA512"
            else -> error("unsupported algorithm")
        }
        val digits = value("digits", "6").toInt()
        val period = if (otpType == OtpType.TOTP) value("period", "30").toInt() else 30
        val counter = if (otpType == OtpType.HOTP) value("counter", "0").toLong() else 0L
        require(digits in 6..8 && period in 5..300 && counter >= 0)
        val secret = Base32Codec.normalize((if (aegis) info else row).get("secret") as String)
        require(secret.length in 2..4096 && secret.length % 8 !in setOf(1, 3, 6))
        SecureBytes.use(Base32Codec.decode(secret)) { require(it.isNotEmpty()) }
        val label = (row.opt("name") as? String).orEmpty().trim()
        val issuer = value("issuer").ifBlank { if (aegis) "" else label }
        val name = if (aegis) label else value("account").ifBlank { label }
        require(name.length <= 2048 && issuer.length <= 2048)
        return TotpAccount(
            name = name.ifBlank { "默认账号" }, issuer = issuer.ifBlank { "通用两步验证" },
            secretKey = secret, otpType = otpType, digits = digits, period = period,
            algorithm = algorithm, counter = counter, isPinned = aegis && row.optBoolean("favorite", false)
        )
    }
}
