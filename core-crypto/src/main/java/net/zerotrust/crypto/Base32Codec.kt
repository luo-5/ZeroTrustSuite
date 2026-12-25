package net.zerotrust.crypto

import java.util.Locale

/**
 * 纯本地 RFC 4648 Base32 编解码器（供 TOTP/HOTP 密钥与高熵随机同步密钥共用）
 */
object Base32Codec {
    private const val ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    fun decode(encodedInput: String): ByteArray {
        val encoded = encodedInput
            .trim()
            .replace("-", "")
            .replace(" ", "")
            .uppercase(Locale.US)
        if (encoded.isEmpty()) return ByteArray(0)

        val cleanEncoded = encoded.trimEnd('=')
        val outputLength = cleanEncoded.length * 5 / 8
        val result = ByteArray(outputLength)

        var buffer = 0
        var bitsLeft = 0
        var count = 0

        for (c in cleanEncoded) {
            val charIndex = ALPHABET.indexOf(c)
            if (charIndex < 0) {
                throw IllegalArgumentException("Illegal Base32 character: $c")
            }
            buffer = (buffer shl 5) or charIndex
            bitsLeft += 5
            if (bitsLeft >= 8) {
                result[count++] = ((buffer shr (bitsLeft - 8)) and 0xFF).toByte()
                bitsLeft -= 8
            }
        }
        return result
    }

    fun encode(data: ByteArray): String {
        if (data.isEmpty()) return ""
        val sb = StringBuilder((data.size * 8 + 4) / 5)
        var buffer = 0
        var bitsLeft = 0
        for (b in data) {
            buffer = (buffer shl 8) or (b.toInt() and 0xFF)
            bitsLeft += 8
            while (bitsLeft >= 5) {
                val index = (buffer shr (bitsLeft - 5)) and 0x1F
                sb.append(ALPHABET[index])
                bitsLeft -= 5
            }
        }
        if (bitsLeft > 0) {
            val index = (buffer shl (5 - bitsLeft)) and 0x1F
            sb.append(ALPHABET[index])
        }
        return sb.toString()
    }
}

