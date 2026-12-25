package net.zerotrust.crypto

import java.security.SecureRandom
import java.util.Arrays
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.math.ln

/**
 * SyncKeyStore 内部密码学与熵值运算辅助（保持 SyncKeyStore.kt 单文件紧凑 <= 420 行）。
 */
internal object SyncKeyCryptoOps {
    private val secureRandom = SecureRandom()
    private const val LN2 = 0.6931471805599453
    private const val BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    fun assessKeyEntropy(chars: CharArray): SyncKeyStore.KeyStrength {
        var start = 0
        var end = chars.size
        while (start < end && chars[start] <= ' ') start++
        while (end > start && chars[end - 1] <= ' ') end--
        val len = end - start
        if (len < SyncKeyStore.MIN_KEY_LENGTH) return SyncKeyStore.KeyStrength.WEAK

        var hasLower = false
        var hasUpper = false
        var hasDigit = false
        var hasSymbol = false
        var hasNonAscii = false
        val uniqueChars = CharArray(len)
        val counts = IntArray(len)
        var uniqueCount = 0

        return try {
            for (i in start until end) {
                val c = chars[i]
                when {
                    c in 'a'..'z' -> hasLower = true
                    c in 'A'..'Z' -> hasUpper = true
                    c in '0'..'9' -> hasDigit = true
                    c.code > 127 -> hasNonAscii = true
                    else -> hasSymbol = true
                }
                var foundIdx = -1
                for (j in 0 until uniqueCount) {
                    if (uniqueChars[j] == c) {
                        foundIdx = j
                        break
                    }
                }
                if (foundIdx >= 0) {
                    counts[foundIdx]++
                } else {
                    uniqueChars[uniqueCount] = c
                    counts[uniqueCount] = 1
                    uniqueCount++
                }
            }
            if (uniqueCount <= 3) return SyncKeyStore.KeyStrength.WEAK

            var poolSize = 0
            if (hasLower) poolSize += 26
            if (hasUpper) poolSize += 26
            if (hasDigit) poolSize += 10
            if (hasSymbol) poolSize += 32
            if (hasNonAscii) poolSize += 64
            if (poolSize <= 1) return SyncKeyStore.KeyStrength.WEAK

            val lenDouble = len.toDouble()
            var shannonPerChar = 0.0
            for (j in 0 until uniqueCount) {
                val p = counts[j].toDouble() / lenDouble
                shannonPerChar -= p * (ln(p) / LN2)
            }
            val maxShannonPerChar = ln(lenDouble) / LN2
            val diversityFactor = if (maxShannonPerChar > 0.0) {
                (shannonPerChar / maxShannonPerChar).coerceIn(0.0, 1.0)
            } else {
                0.0
            }
            val effectiveBits = (lenDouble * (ln(poolSize.toDouble()) / LN2)) * diversityFactor
            when {
                effectiveBits >= 100.0 && len >= 20 -> SyncKeyStore.KeyStrength.CRYPTO_GRADE
                effectiveBits >= 75.0 && len >= 12 -> SyncKeyStore.KeyStrength.STRONG
                effectiveBits >= 50.0 && len >= 10 -> SyncKeyStore.KeyStrength.MODERATE
                else -> SyncKeyStore.KeyStrength.WEAK
            }
        } finally {
            Arrays.fill(uniqueChars, '\u0000')
            Arrays.fill(counts, 0)
        }
    }

    /**
     * 直接在 CharArray 上生成 ZT-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX（120-bit CSPRNG），不产生中间 String。
     */
    fun generateRandomSyncKeyChars(): CharArray {
        val randomBytes = ByteArray(15)
        val out = CharArray(32)
        return try {
            secureRandom.nextBytes(randomBytes)
            out[0] = 'Z'
            out[1] = 'T'
            out[2] = '-'
            var outPos = 3
            var emittedB32 = 0
            for (block in 0 until 3) {
                val off = block * 5
                val b0 = randomBytes[off].toInt() and 0xFF
                val b1 = randomBytes[off + 1].toInt() and 0xFF
                val b2 = randomBytes[off + 2].toInt() and 0xFF
                val b3 = randomBytes[off + 3].toInt() and 0xFF
                val b4 = randomBytes[off + 4].toInt() and 0xFF
                val indices = intArrayOf(
                    (b0 ushr 3) and 0x1F,
                    ((b0 and 0x07) shl 2) or (b1 ushr 6),
                    (b1 ushr 1) and 0x1F,
                    ((b1 and 0x01) shl 4) or (b2 ushr 4),
                    ((b2 and 0x0F) shl 1) or (b3 ushr 7),
                    (b3 ushr 2) and 0x1F,
                    ((b3 and 0x03) shl 3) or (b4 ushr 5),
                    b4 and 0x1F
                )
                for (idx in indices) {
                    if (emittedB32 > 0 && emittedB32 % 4 == 0) {
                        out[outPos++] = '-'
                    }
                    out[outPos++] = BASE32_ALPHABET[idx]
                    emittedB32++
                }
                Arrays.fill(indices, 0)
            }
            out
        } finally {
            Arrays.fill(randomBytes, 0.toByte())
        }
    }

    fun hmacSha256Hex(secretChars: CharArray, domainTag: String): String {
        val keyBytes = CharUtils.charsToUtf8Bytes(secretChars)
        return try {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(keyBytes, "HmacSHA256"))
            val digest = mac.doFinal(domainTag.toByteArray(Charsets.UTF_8))
            digest.joinToString("") { "%02x".format(it) }
        } finally {
            Arrays.fill(keyBytes, 0.toByte())
        }
    }
}
