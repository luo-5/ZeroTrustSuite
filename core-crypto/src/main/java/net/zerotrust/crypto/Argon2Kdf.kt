package net.zerotrust.crypto

import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import java.security.SecureRandom
import java.util.Arrays

/**
 * 工业级 Argon2id (RFC 9106) 密钥派生引擎
 * 配置高内存成本 (64MB)、3 轮迭代、4 并行线程，
 * 专为抵抗大规模 GPU / ASIC 硬件暴力字典攻击设计。
 */
object Argon2Kdf {
    private const val DEFAULT_ITERATIONS = 3
    private const val DEFAULT_MEMORY_KB = 65536 // 64 MB
    private const val DEFAULT_PARALLELISM = 4
    const val DEFAULT_KEY_LENGTH = 32 // 256 bits
    const val DEFAULT_SALT_LENGTH = 16 // 128 bits

    private val secureRandom = SecureRandom()

    fun generateSalt(length: Int = DEFAULT_SALT_LENGTH): ByteArray {
        val salt = ByteArray(length)
        secureRandom.nextBytes(salt)
        return salt
    }

    /**
     * 从用户主密码字符数组与盐值派生 256 位高强度密钥。
     * 密码输入使用 CharArray 并在计算完毕后主动抹零。
     */
    fun deriveKey(
        passwordChars: CharArray,
        salt: ByteArray,
        iterations: Int = DEFAULT_ITERATIONS,
        memoryKb: Int = DEFAULT_MEMORY_KB,
        parallelism: Int = DEFAULT_PARALLELISM,
        keyLength: Int = DEFAULT_KEY_LENGTH
    ): SecureBytes {
        // Includes the full historical PIN parameter range. V3 envelopes apply tighter limits.
        require(memoryKb in 1024..262144 && iterations in 1..20 && parallelism in 1..16) {
            "Argon2 parameters outside the supported range"
        }
        require(keyLength in 4..1024) { "Invalid derived key length" }
        val passwordBytes = CharUtils.charsToUtf8Bytes(passwordChars)
        return try {
            val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
                .withVersion(Argon2Parameters.ARGON2_VERSION_13)
                .withIterations(iterations)
                .withMemoryAsKB(memoryKb)
                .withParallelism(parallelism)
                .withSalt(salt)
                .build()

            val generator = Argon2BytesGenerator()
            generator.init(params)

            val outputKey = ByteArray(keyLength)
            var success = false
            try {
                generator.generateBytes(passwordBytes, outputKey, 0, outputKey.size)
                SecureBytes(outputKey).also { success = true }
            } finally {
                if (!success) outputKey.fill(0)
                params.clear()
            }
        } finally {
            Arrays.fill(passwordBytes, 0.toByte())
        }
    }
}
