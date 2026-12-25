package net.zerotrust.crypto

import java.security.SecureRandom
import java.util.Arrays

/**
 * 有限域 GF(2^8) 门限秘密分享引擎（Shamir's Secret Sharing）
 * - 采用 AES 不可约多项式 P(x) = x^8 + x^4 + x^3 + x + 1 (0x11B)
 * - 乘法与求逆均采用无查表的恒定时间位运算实现，避免缓存时序侧信道
 * - 支持任意 1 <= threshold <= totalShares <= 16（含 1-of-1 单卡、2-of-3、3-of-5）
 */
object ShamirSecretSharing {

    const val MIN_SHARES = 1
    const val MAX_SHARES = 16
    private const val AES_POLY = 0x11B
    private val secureRandom = SecureRandom()

    data class Share(
        val index: Int,
        val data: ByteArray
    ) {
        fun wipe() {
            Arrays.fill(data, 0.toByte())
        }

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Share) return false
            return index == other.index && data.contentEquals(other.data)
        }

        override fun hashCode(): Int = 31 * index + data.contentHashCode()
    }

    /**
     * 将 secret 拆分为 totalShares 份分片，任意 threshold 份可精确还原，少于 threshold 份泄露 0 bit 信息。
     */
    fun split(secret: ByteArray, threshold: Int, totalShares: Int): List<Share> {
        require(secret.isNotEmpty()) { "Secret must not be empty" }
        require(threshold in MIN_SHARES..MAX_SHARES) { "Threshold must be in $MIN_SHARES..$MAX_SHARES" }
        require(totalShares in threshold..MAX_SHARES) { "Total shares must be in $threshold..$MAX_SHARES" }

        if (threshold == 1) {
            return (1..totalShares).map { idx -> Share(idx, secret.copyOf()) }
        }

        val shareBuffers = Array(totalShares) { ByteArray(secret.size) }
        val randomCoeffs = ByteArray(threshold - 1)
        try {
            for (bytePos in secret.indices) {
                secureRandom.nextBytes(randomCoeffs)
                val a0 = secret[bytePos].toInt() and 0xFF
                for (shareIdx in 1..totalShares) {
                    // Horner 求值：f(x) = ((c_{k-1} * x + c_{k-2}) * x + ... ) * x + a0
                    var acc = 0
                    for (cIdx in randomCoeffs.lastIndex downTo 0) {
                        acc = gfMul(acc, shareIdx) xor (randomCoeffs[cIdx].toInt() and 0xFF)
                    }
                    acc = gfMul(acc, shareIdx) xor a0
                    shareBuffers[shareIdx - 1][bytePos] = acc.toByte()
                }
            }
            return (1..totalShares).map { idx -> Share(idx, shareBuffers[idx - 1]) }
        } catch (t: Throwable) {
            shareBuffers.forEach { Arrays.fill(it, 0.toByte()) }
            throw t
        } finally {
            Arrays.fill(randomCoeffs, 0.toByte())
        }
    }

    /**
     * 通过拉格朗日插值在 x = 0 处重构原始秘密。
     * 调用方需确保传入至少 threshold 份来自同一批次、且 index 互不重复的分片。
     */
    fun combine(shares: List<Share>): ByteArray {
        require(shares.isNotEmpty()) { "At least one share is required" }
        val secretLen = shares.first().data.size
        require(secretLen > 0) { "Share payload must not be empty" }

        val seenIndices = HashSet<Int>(shares.size)
        for (share in shares) {
            require(share.index in 1..255) { "Share index must be in 1..255" }
            require(share.data.size == secretLen) { "All shares must have identical length" }
            require(seenIndices.add(share.index)) { "Duplicate share index: ${share.index}" }
        }

        if (shares.size == 1) {
            return shares[0].data.copyOf()
        }

        val k = shares.size
        val lagrangeWeights = IntArray(k)
        val result = ByteArray(secretLen)
        try {
            // 预计算每个分片在 x=0 处的拉格朗日基函数权重 L_j(0) = Π_{m!=j} x_m / (x_j ^ x_m)
            for (j in 0 until k) {
                val xj = shares[j].index
                var num = 1
                var den = 1
                for (m in 0 until k) {
                    if (m == j) continue
                    val xm = shares[m].index
                    num = gfMul(num, xm)
                    den = gfMul(den, xj xor xm)
                }
                lagrangeWeights[j] = gfMul(num, gfInv(den))
            }

            for (bytePos in 0 until secretLen) {
                var acc = 0
                for (j in 0 until k) {
                    val yj = shares[j].data[bytePos].toInt() and 0xFF
                    acc = acc xor gfMul(yj, lagrangeWeights[j])
                }
                result[bytePos] = acc.toByte()
            }
            return result
        } finally {
            Arrays.fill(lagrangeWeights, 0)
        }
    }

    /**
     * 恒定时间 GF(2^8) 乘法（Russian Peasant 算法，无查表分支泄漏）
     */
    internal fun gfMul(a: Int, b: Int): Int {
        var x = a and 0xFF
        var y = b and 0xFF
        var p = 0
        for (bit in 0 until 8) {
            val lsbMask = -(y and 1)
            p = p xor (x and lsbMask)
            val hiBitMask = -((x ushr 7) and 1)
            x = ((x shl 1) xor (AES_POLY and hiBitMask)) and 0xFF
            y = y ushr 1
        }
        return p and 0xFF
    }

    /**
     * 恒定时间 GF(2^8) 乘法逆元：费马小定理 a^(-1) = a^254 (mod 0x11B)
     */
    internal fun gfInv(a: Int): Int {
        val v = a and 0xFF
        require(v != 0) { "Zero has no multiplicative inverse in GF(2^8)" }
        var sq = v
        var res = 1
        // 254 = 0b11111110 -> 乘以 a^2, a^4, a^8, a^16, a^32, a^64, a^128
        for (i in 0 until 7) {
            sq = gfMul(sq, sq)
            res = gfMul(res, sq)
        }
        return res and 0xFF
    }
}
