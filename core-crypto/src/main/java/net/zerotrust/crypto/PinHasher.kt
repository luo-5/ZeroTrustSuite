package net.zerotrust.crypto

import java.security.MessageDigest
import java.util.Arrays
import java.util.Base64

/**
 * 交互级 Argon2id 安全 PIN 哈希校验器
 * 采用 16MB 内存成本、2 轮迭代、2 并行度：
 * - V3 自描述存储格式 (默认输出): "v3$m=16384,t=2,p=2$<base64Salt>$<base64Hash>"
 * - V2 历史存储格式 (向后兼容): "v2$<base64Salt>$<base64Hash>"
 * - 严格校验盐长度 (16B)、哈希长度 (32B) 及参数安全边界，防止畸形输入引发 DoS 或 OOM。
 */
object PinHasher {
    private const val PREFIX_V2 = "v2$"
    private const val PREFIX_V3 = "v3$"
    private const val PIN_MEMORY_KB = 16384 // 16 MB
    private const val PIN_ITERATIONS = 2
    private const val PIN_PARALLELISM = 2
    private const val EXPECTED_SALT_BYTES = 16
    private const val EXPECTED_HASH_BYTES = 32

    // V3 自描述参数安全边界（防止恶意篡改参数造成 OOM / CPU DoS）
    private const val MIN_MEMORY_KB = 1024
    private const val MAX_MEMORY_KB = 262144 // 256 MB
    private const val MIN_ITERATIONS = 1
    private const val MAX_ITERATIONS = 20
    private const val MIN_PARALLELISM = 1
    private const val MAX_PARALLELISM = 16

    fun hashPin(pinChars: CharArray): String {
        val salt = Argon2Kdf.generateSalt(EXPECTED_SALT_BYTES)
        val derived = Argon2Kdf.deriveKey(
            passwordChars = pinChars,
            salt = salt,
            iterations = PIN_ITERATIONS,
            memoryKb = PIN_MEMORY_KB,
            parallelism = PIN_PARALLELISM,
            keyLength = EXPECTED_HASH_BYTES
        )
        return try {
            val saltB64 = Base64.getEncoder().encodeToString(salt)
            val hashB64 = derived.useBytes { raw ->
                Base64.getEncoder().encodeToString(raw)
            }
            "${PREFIX_V3}m=$PIN_MEMORY_KB,t=$PIN_ITERATIONS,p=$PIN_PARALLELISM\$$saltB64\$$hashB64"
        } finally {
            derived.close()
        }
    }

    fun isV2Hash(storedHash: String?): Boolean {
        return storedHash != null && storedHash.startsWith(PREFIX_V2)
    }

    fun isV3Hash(storedHash: String?): Boolean {
        return storedHash != null && storedHash.startsWith(PREFIX_V3)
    }

    fun isModernHash(storedHash: String?): Boolean {
        return isV3Hash(storedHash) || isV2Hash(storedHash)
    }

    /**
     * 统一校验现代 Argon2id PIN 哈希（无缝兼容 V3 自描述格式与 V2 历史格式）
     */
    fun verifyPin(pinChars: CharArray, storedHash: String): Boolean {
        return when {
            isV3Hash(storedHash) -> verifyPinV3(pinChars, storedHash)
            isV2Hash(storedHash) -> verifyPinV2(pinChars, storedHash)
            else -> false
        }
    }

    fun verifyPinV3(pinChars: CharArray, storedHash: String): Boolean {
        if (!storedHash.startsWith(PREFIX_V3)) return false
        val parts = storedHash.removePrefix(PREFIX_V3).split('$')
        if (parts.size != 3) return false

        val parsedParams = parseV3Params(parts[0]) ?: return false
        val (memoryKb, iterations, parallelism) = parsedParams

        val salt = try {
            Base64.getDecoder().decode(parts[1])
        } catch (_: Exception) {
            return false
        }
        val expected = try {
            Base64.getDecoder().decode(parts[2])
        } catch (_: Exception) {
            return false
        }

        if (salt.size != EXPECTED_SALT_BYTES || expected.size != EXPECTED_HASH_BYTES) {
            Arrays.fill(expected, 0.toByte())
            return false
        }

        var derived: SecureBytes? = null
        return try {
            derived = Argon2Kdf.deriveKey(
                passwordChars = pinChars,
                salt = salt,
                iterations = iterations,
                memoryKb = memoryKb,
                parallelism = parallelism,
                keyLength = EXPECTED_HASH_BYTES
            )
            derived.useBytes { raw ->
                MessageDigest.isEqual(raw, expected)
            }
        } finally {
            derived?.close()
            Arrays.fill(expected, 0.toByte())
        }
    }

    fun verifyPinV2(pinChars: CharArray, storedHash: String): Boolean {
        if (!storedHash.startsWith(PREFIX_V2)) return false
        val parts = storedHash.removePrefix(PREFIX_V2).split('$')
        if (parts.size != 2) return false

        val salt = try {
            Base64.getDecoder().decode(parts[0])
        } catch (_: Exception) {
            return false
        }
        val expected = try {
            Base64.getDecoder().decode(parts[1])
        } catch (_: Exception) {
            return false
        }

        if (salt.size != EXPECTED_SALT_BYTES || expected.size != EXPECTED_HASH_BYTES) {
            Arrays.fill(expected, 0.toByte())
            return false
        }

        var derived: SecureBytes? = null
        return try {
            derived = Argon2Kdf.deriveKey(
                passwordChars = pinChars,
                salt = salt,
                iterations = PIN_ITERATIONS,
                memoryKb = PIN_MEMORY_KB,
                parallelism = PIN_PARALLELISM,
                keyLength = EXPECTED_HASH_BYTES
            )
            derived.useBytes { raw ->
                MessageDigest.isEqual(raw, expected)
            }
        } finally {
            derived?.close()
            Arrays.fill(expected, 0.toByte())
        }
    }

    private fun parseV3Params(paramSegment: String): Triple<Int, Int, Int>? {
        val entries = paramSegment.split(',')
        if (entries.size != 3) return null
        var memoryKb: Int? = null
        var iterations: Int? = null
        var parallelism: Int? = null

        for (entry in entries) {
            val kv = entry.split('=')
            if (kv.size != 2) return null
            val value = kv[1].toIntOrNull() ?: return null
            when (kv[0]) {
                "m" -> {
                    if (memoryKb != null || value !in MIN_MEMORY_KB..MAX_MEMORY_KB) return null
                    memoryKb = value
                }
                "t" -> {
                    if (iterations != null || value !in MIN_ITERATIONS..MAX_ITERATIONS) return null
                    iterations = value
                }
                "p" -> {
                    if (parallelism != null || value !in MIN_PARALLELISM..MAX_PARALLELISM) return null
                    parallelism = value
                }
                else -> return null
            }
        }
        if (memoryKb == null || iterations == null || parallelism == null) return null
        return Triple(memoryKb, iterations, parallelism)
    }
}
