package net.zerotrust.authenticator.nfc

import net.zerotrust.authenticator.OtpType
import net.zerotrust.authenticator.TotpAccount
import net.zerotrust.crypto.Base32Codec
import net.zerotrust.crypto.WipeableByteArrayOutputStream
import java.io.ByteArrayInputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.util.Arrays
import java.util.Locale

internal object NfcCompactBinaryCodecV2 {

    private const val VAULT_BINARY_VERSION_V2: Byte = 0x02

    fun serializeAccountsBinary(accounts: List<TotpAccount>): ByteArray {
        val baos = WipeableByteArrayOutputStream()
        val out = DataOutputStream(baos)
        return try {
            out.writeByte(VAULT_BINARY_VERSION_V2.toInt())
            out.writeShort(accounts.size)

            for (acc in accounts) {
                val algoBits = when (acc.algorithm.uppercase(Locale.US)) {
                    "HMACSHA256", "SHA256" -> 1
                    "HMACSHA512", "SHA512" -> 2
                    else -> 0
                }
                val digitsBits = when (acc.digits.coerceIn(6, 8)) {
                    7 -> 1
                    8 -> 2
                    else -> 0
                }
                val nonDefaultPeriod = acc.otpType == OtpType.TOTP && acc.period != 30
                var rawUtf8Secret = false
                val secretBytes = try {
                    val decoded = Base32Codec.decode(acc.secretKey)
                    if (decoded.isEmpty()) {
                        rawUtf8Secret = true
                        acc.secretKey.toByteArray(Charsets.UTF_8)
                    } else {
                        decoded
                    }
                } catch (_: Exception) {
                    rawUtf8Secret = true
                    acc.secretKey.toByteArray(Charsets.UTF_8)
                }

                try {
                    var flags = 0
                    if (acc.otpType == OtpType.HOTP) flags = flags or NfcCompactCodecV1Legacy.FLAG_HOTP
                    flags = flags or (algoBits shl NfcCompactCodecV1Legacy.FLAG_ALGO_SHIFT)
                    flags = flags or (digitsBits shl NfcCompactCodecV1Legacy.FLAG_DIGITS_SHIFT)
                    if (acc.isPinned) flags = flags or NfcCompactCodecV1Legacy.FLAG_PINNED
                    if (nonDefaultPeriod) flags = flags or NfcCompactCodecV1Legacy.FLAG_NON_DEFAULT_PERIOD
                    if (rawUtf8Secret) flags = flags or NfcCompactCodecV1Legacy.FLAG_RAW_UTF8_SECRET

                    out.writeByte(flags)
                    if (nonDefaultPeriod) out.writeShort(acc.period.coerceIn(5, 300))
                    if (acc.otpType == OtpType.HOTP) out.writeLong(acc.counter)
                    out.writeLong(acc.updatedAt)

                    writeShortUtf8Safely(out, acc.issuer)
                    writeShortUtf8Safely(out, acc.name)
                    require(secretBytes.size <= 255) { "单条密钥字节数超限 (${secretBytes.size})" }
                    out.writeByte(secretBytes.size)
                    out.write(secretBytes)
                } finally {
                    Arrays.fill(secretBytes, 0.toByte())
                }
            }
            out.flush()
            baos.toByteArrayAndWipe()
        } finally {
            baos.close()
        }
    }

    fun deserializeAccountsBinary(raw: ByteArray): List<TotpAccount> {
        val inp = DataInputStream(ByteArrayInputStream(raw))
        val ver = inp.readByte()
        if (ver == NfcCompactCodecV1Legacy.VAULT_BINARY_VERSION_V1) {
            return NfcCompactCodecV1Legacy.deserializeAccountsBinaryV1(raw)
        }
        if (ver != VAULT_BINARY_VERSION_V2) {
            throw IllegalArgumentException("不支持的紧凑账号格式版本: $ver")
        }
        val count = inp.readUnsignedShort()
        val result = ArrayList<TotpAccount>(count)

        for (i in 0 until count) {
            val flags = inp.readUnsignedByte()
            val isHotp = (flags and NfcCompactCodecV1Legacy.FLAG_HOTP) != 0
            val algo = when ((flags ushr NfcCompactCodecV1Legacy.FLAG_ALGO_SHIFT) and NfcCompactCodecV1Legacy.FLAG_ALGO_MASK) {
                1 -> "HmacSHA256"
                2 -> "HmacSHA512"
                else -> "HmacSHA1"
            }
            val digits = when ((flags ushr NfcCompactCodecV1Legacy.FLAG_DIGITS_SHIFT) and NfcCompactCodecV1Legacy.FLAG_DIGITS_MASK) {
                1 -> 7
                2 -> 8
                else -> 6
            }
            val isPinned = (flags and NfcCompactCodecV1Legacy.FLAG_PINNED) != 0
            val hasNonDefaultPeriod = (flags and NfcCompactCodecV1Legacy.FLAG_NON_DEFAULT_PERIOD) != 0
            val isRawUtf8Secret = (flags and NfcCompactCodecV1Legacy.FLAG_RAW_UTF8_SECRET) != 0

            val period = if (hasNonDefaultPeriod) inp.readUnsignedShort().coerceIn(5, 300) else 30
            val counter = if (isHotp) inp.readLong() else 0L
            val updatedAt = inp.readLong()

            val issuer = NfcCompactCodecV1Legacy.readShortUtf8(inp)
            val name = NfcCompactCodecV1Legacy.readShortUtf8(inp)
            val secretBytes = NfcCompactCodecV1Legacy.readShortBytes(inp)
            val secretStr = try {
                if (isRawUtf8Secret) String(secretBytes, Charsets.UTF_8) else Base32Codec.encode(secretBytes)
            } finally {
                Arrays.fill(secretBytes, 0.toByte())
            }

            result.add(
                TotpAccount(
                    name = name,
                    issuer = issuer,
                    secretKey = secretStr,
                    digits = digits,
                    period = period,
                    algorithm = algo,
                    otpType = if (isHotp) OtpType.HOTP else OtpType.TOTP,
                    counter = counter,
                    isPinned = isPinned,
                    updatedAt = updatedAt
                )
            )
        }
        return result
    }

    /**
     * 按 Unicode 码点边界安全截断 UTF-8 字节数组，绝不切裂多字节字符或代理对。
     */
    fun truncateUtf8BytesSafely(text: String, maxBytes: Int = 255): ByteArray {
        val raw = text.toByteArray(Charsets.UTF_8)
        if (raw.size <= maxBytes) return raw

        val out = WipeableByteArrayOutputStream(maxBytes)
        return try {
            var i = 0
            while (i < text.length) {
                val cp = Character.codePointAt(text, i)
                val charCount = Character.charCount(cp)
                val cpBytes = text.substring(i, i + charCount).toByteArray(Charsets.UTF_8)
                if (out.size() + cpBytes.size > maxBytes) break
                out.write(cpBytes)
                i += charCount
            }
            out.toByteArrayAndWipe()
        } finally {
            out.close()
        }
    }

    private fun writeShortUtf8Safely(out: DataOutputStream, text: String) {
        val clipped = truncateUtf8BytesSafely(text, 255)
        out.writeByte(clipped.size)
        out.write(clipped)
    }
}
