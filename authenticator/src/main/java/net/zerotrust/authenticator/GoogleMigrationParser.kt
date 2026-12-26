package net.zerotrust.authenticator

import net.zerotrust.crypto.Base32Codec
import net.zerotrust.crypto.WipeableByteArrayOutputStream
import java.net.URLDecoder
import java.net.URLEncoder
import java.util.Arrays
import java.util.Base64
import java.util.Locale

/**
 * 谷歌身份验证器 (Google Authenticator) 批量迁移协议解析与编码器
 * 完整支持 Protobuf MigrationPayload (含 TOTP 与 HOTP 计数器字段)
 */
object GoogleMigrationParser {

    fun isMigrationUri(inputString: String): Boolean {
        return inputString.trim().lowercase(Locale.US).startsWith("otpauth-migration://")
    }

    /**
     * 将账号列表按每页 maxPerBatch 个打包为标准 otpauth-migration://offline?data=... URI 列表
     */
    fun encodeMigrationUris(accounts: List<TotpAccount>, maxPerBatch: Int = 8): List<String> {
        if (accounts.isEmpty()) return emptyList()
        val chunks = accounts.chunked(maxPerBatch.coerceAtLeast(1))
        val batchId = (System.currentTimeMillis() / 1000L).toInt() and 0x7FFFFFFF

        return chunks.mapIndexed { index, batch ->
            val payloadOut = WipeableByteArrayOutputStream()
            var payloadBytes: ByteArray? = null
            try {
                for (acc in batch) {
                    val otpBytes = encodeOtpParameters(acc)
                    try {
                        if (otpBytes.isNotEmpty()) {
                            // field 1 (otp_parameters), wire type 2 (length-delimited) -> tag = 0x0A
                            writeVarint(payloadOut, 0x0AL)
                            writeVarint(payloadOut, otpBytes.size.toLong())
                            payloadOut.write(otpBytes)
                        }
                    } finally {
                        Arrays.fill(otpBytes, 0.toByte())
                    }
                }
                // field 2: version = 1 (tag = 0x10)
                writeVarint(payloadOut, 0x10L)
                writeVarint(payloadOut, 1L)
                // field 3: batch_size (tag = 0x18)
                writeVarint(payloadOut, 0x18L)
                writeVarint(payloadOut, chunks.size.toLong())
                // field 4: batch_index (tag = 0x20)
                writeVarint(payloadOut, 0x20L)
                writeVarint(payloadOut, index.toLong())
                // field 5: batch_id (tag = 0x28)
                writeVarint(payloadOut, 0x28L)
                writeVarint(payloadOut, batchId.toLong())

                payloadBytes = payloadOut.toByteArrayAndWipe()
                val b64 = Base64.getEncoder().encodeToString(payloadBytes)
                val encodedData = URLEncoder.encode(b64, "UTF-8")
                "otpauth-migration://offline?data=$encodedData"
            } finally {
                payloadBytes?.let { Arrays.fill(it, 0.toByte()) }
                payloadOut.close()
            }
        }
    }

    private fun encodeOtpParameters(account: TotpAccount): ByteArray {
        val secretBytes = try {
            Base32Codec.decode(account.secretKey)
        } catch (_: Exception) {
            return ByteArray(0)
        }
        if (secretBytes.isEmpty()) return ByteArray(0)

        val out = WipeableByteArrayOutputStream()
        return try {
            // field 1: secret (bytes) -> tag = 0x0A
            writeVarint(out, 0x0AL)
            writeVarint(out, secretBytes.size.toLong())
            out.write(secretBytes)

            // field 2: name (string) -> tag = 0x12
            val fullName = if (account.issuer.isNotBlank() && !account.name.startsWith("${account.issuer}:")) {
                "${account.issuer}:${account.name}"
            } else {
                account.name
            }
            val nameBytes = fullName.toByteArray(Charsets.UTF_8)
            writeVarint(out, 0x12L)
            writeVarint(out, nameBytes.size.toLong())
            out.write(nameBytes)

            // field 3: issuer (string) -> tag = 0x1A
            if (account.issuer.isNotBlank()) {
                val issuerBytes = account.issuer.toByteArray(Charsets.UTF_8)
                writeVarint(out, 0x1AL)
                writeVarint(out, issuerBytes.size.toLong())
                out.write(issuerBytes)
            }

            // field 4: algorithm (enum: 1=SHA1, 2=SHA256, 3=SHA512) -> tag = 0x20
            val algoCode = when (account.algorithm.uppercase(Locale.US)) {
                "HMACSHA256", "SHA256" -> 2L
                "HMACSHA512", "SHA512" -> 3L
                else -> 1L
            }
            writeVarint(out, 0x20L)
            writeVarint(out, algoCode)

            // field 5: digits (enum: 1=SIX, 2=EIGHT) -> tag = 0x28
            val digitsCode = if (account.digits == 8) 2L else 1L
            writeVarint(out, 0x28L)
            writeVarint(out, digitsCode)

            // field 6: type (enum: 1=HOTP, 2=TOTP) -> tag = 0x30
            val typeCode = if (account.otpType == OtpType.HOTP) 1L else 2L
            writeVarint(out, 0x30L)
            writeVarint(out, typeCode)

            // field 7: counter (int64, for HOTP) -> tag = (7 shl 3) or 0 = 0x38
            if (account.otpType == OtpType.HOTP) {
                writeVarint(out, 0x38L)
                writeVarint(out, account.counter.coerceAtLeast(0L))
            }

            out.toByteArrayAndWipe()
        } finally {
            Arrays.fill(secretBytes, 0.toByte())
            out.close()
        }
    }

    private fun writeVarint(out: WipeableByteArrayOutputStream, value: Long) {
        var v = value
        while (true) {
            if ((v and 0x7FL.inv()) == 0L) {
                out.write(v.toInt())
                return
            } else {
                out.write(((v.toInt() and 0x7F) or 0x80))
                v = v ushr 7
            }
        }
    }

    fun parse(inputUri: String): List<TotpAccount> {
        val trimmed = inputUri.trim()
        if (!isMigrationUri(trimmed)) return emptyList()

        val qIdx = trimmed.indexOf('?')
        if (qIdx < 0) return emptyList()
        val queryString = trimmed.substring(qIdx + 1)

        var dataB64: String? = null
        for (param in queryString.split('&')) {
            val parts = param.split('=', limit = 2)
            if (parts.size == 2 && parts[0].equals("data", ignoreCase = true)) {
                dataB64 = try {
                    URLDecoder.decode(parts[1], "UTF-8")
                } catch (_: IllegalArgumentException) {
                    return emptyList()
                }
                break
            }
        }
        if (dataB64.isNullOrBlank()) return emptyList()

        val cleanB64 = dataB64.trim().replace(' ', '+').replace('-', '+').replace('_', '/')
        val mod = cleanB64.length % 4
        val paddedB64 = if (mod > 0) cleanB64 + "=".repeat(4 - mod) else cleanB64

        val rawBytes = try {
            Base64.getDecoder().decode(paddedB64)
        } catch (_: Exception) {
            return emptyList()
        }

        val accounts = mutableListOf<TotpAccount>()
        try {
            var pos = 0
            while (pos < rawBytes.size) {
                val tagVal = readVarint(rawBytes, pos) ?: return emptyList()
                pos = tagVal.second
                val wireType = tagVal.first.toInt() and 0x07
                val fieldNum = (tagVal.first ushr 3).toInt()

                when (wireType) {
                    0 -> {
                        val v = readVarint(rawBytes, pos) ?: return emptyList()
                        pos = v.second
                    }
                    1 -> {
                        if (pos + 8 > rawBytes.size) return emptyList()
                        pos += 8
                    }
                    2 -> {
                        val lenVal = readVarint(rawBytes, pos) ?: return emptyList()
                        pos = lenVal.second
                        val rawLen = lenVal.first
                        if (rawLen < 0L || rawLen > (rawBytes.size - pos).toLong()) return emptyList()
                        val length = rawLen.toInt()
                        val subMessage = rawBytes.copyOfRange(pos, pos + length)
                        pos += length

                        try {
                            if (fieldNum == 1) {
                                accounts.add(parseOtpParameters(subMessage) ?: return emptyList())
                            }
                        } finally {
                            Arrays.fill(subMessage, 0.toByte())
                        }
                    }
                    5 -> {
                        if (pos + 4 > rawBytes.size) return emptyList()
                        pos += 4
                    }
                    else -> return emptyList()
                }
            }
            return accounts
        } finally {
            Arrays.fill(rawBytes, 0.toByte())
        }
    }

    private fun parseOtpParameters(bytes: ByteArray): TotpAccount? {
        var pos = 0
        var secretBytes: ByteArray? = null
        var name = ""
        var issuer = ""
        var algo = 1
        var digits = 1
        var type = 2
        var counter = 0L

        return try {
            while (pos < bytes.size) {
                val tagVal = readVarint(bytes, pos) ?: return null
                pos = tagVal.second
                val wireType = tagVal.first.toInt() and 0x07
                val fieldNum = (tagVal.first ushr 3).toInt()

                when (wireType) {
                    0 -> {
                        val v = readVarint(bytes, pos) ?: return null
                        pos = v.second
                        when (fieldNum) {
                            4 -> algo = v.first.toInt()
                            5 -> digits = v.first.toInt()
                            6 -> type = v.first.toInt()
                            7 -> counter = v.first.coerceAtLeast(0L)
                        }
                    }
                    1 -> {
                        if (pos + 8 > bytes.size) return null
                        pos += 8
                    }
                    2 -> {
                        val lenVal = readVarint(bytes, pos) ?: return null
                        pos = lenVal.second
                        val rawLen = lenVal.first
                        if (rawLen < 0L || rawLen > (bytes.size - pos).toLong()) return null
                        val length = rawLen.toInt()
                        val subData = bytes.copyOfRange(pos, pos + length)
                        pos += length

                        when (fieldNum) {
                            1 -> {
                                secretBytes?.let { Arrays.fill(it, 0.toByte()) }
                                secretBytes = subData
                            }
                            2 -> name = String(subData, Charsets.UTF_8)
                            3 -> issuer = String(subData, Charsets.UTF_8)
                        }
                        if (fieldNum != 1) {
                            Arrays.fill(subData, 0.toByte())
                        }
                    }
                    5 -> {
                        if (pos + 4 > bytes.size) return null
                        pos += 4
                    }
                    else -> return null
                }
            }

            if (algo !in 0..3 || digits !in 0..2 || type !in 0..2) return null
            val secret = secretBytes
            if (secret == null || secret.isEmpty()) return null
            val base32Secret = Base32Codec.encode(secret)
            if (base32Secret.isBlank()) return null

            var finalIssuer = issuer.trim()
            var finalName = name.trim()
            if (finalIssuer.isEmpty() && finalName.contains(':')) {
                val p = finalName.split(':', limit = 2)
                finalIssuer = p[0].trim()
                finalName = p[1].trim()
            } else if (finalIssuer.isNotEmpty() && finalName.startsWith("$finalIssuer:", ignoreCase = true)) {
                finalName = finalName.substring(finalIssuer.length + 1).trim()
            }

            val algorithm = when (algo) {
                2 -> "HmacSHA256"
                3 -> "HmacSHA512"
                else -> "HmacSHA1"
            }

            val digitCount = if (digits == 2) 8 else 6
            val otpType = if (type == 1) OtpType.HOTP else OtpType.TOTP

            TotpAccount(
                issuer = finalIssuer.ifBlank { "Google" },
                name = finalName.ifBlank { "迁移账号" },
                secretKey = base32Secret,
                digits = digitCount,
                period = 30,
                algorithm = algorithm,
                otpType = otpType,
                counter = if (otpType == OtpType.HOTP) counter else 0L
            )
        } finally {
            secretBytes?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    private fun readVarint(bytes: ByteArray, startPos: Int): Pair<Long, Int>? {
        var result = 0L
        var shift = 0
        var pos = startPos
        while (pos < bytes.size) {
            val b = bytes[pos].toLong() and 0xFF
            pos++
            if (shift == 63 && b > 1) return null
            result = result or ((b and 0x7F) shl shift)
            if ((b and 0x80) == 0L) {
                return Pair(result, pos)
            }
            shift += 7
            if (shift >= 64) return null
        }
        return null
    }
}
