package net.zerotrust.authenticator

import net.zerotrust.crypto.Base32Codec
import java.nio.ByteBuffer
import java.security.GeneralSecurityException
import java.util.Arrays
import java.util.Collections
import java.util.Locale
import java.util.WeakHashMap
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * 工业标准 TOTP (RFC 6238) 与 HOTP (RFC 4226) 计算引擎
 * 支持锁定应用时主动调用 clearCache() 物理抹零解码密钥缓存并重置/清空全部 threadLocalMacMap 中的 Mac 实例。
 */
object TotpGenerator {

    private val cacheLock = Any()
    private val secretBytesCache = ConcurrentHashMap<String, ByteArray>()

    private val macRegistryLock = Any()
    private val registeredMacMaps = Collections.newSetFromMap(WeakHashMap<HashMap<String, Mac>, Boolean>())

    @Volatile
    private var threadLocalMacMap: ThreadLocal<HashMap<String, Mac>> = newThreadLocalMacMap()

    private val POW10 = intArrayOf(
        1, 10, 100, 1_000, 10_000, 100_000, 1_000_000, 10_000_000, 100_000_000, 1_000_000_000
    )

    private fun newThreadLocalMacMap(): ThreadLocal<HashMap<String, Mac>> {
        return object : ThreadLocal<HashMap<String, Mac>>() {
            override fun initialValue(): HashMap<String, Mac> {
                val map = HashMap<String, Mac>(4)
                synchronized(macRegistryLock) {
                    registeredMacMaps.add(map)
                }
                return map
            }
        }
    }

    private fun getDecodedSecretCopy(secretBase32: String): ByteArray {
        synchronized(cacheLock) {
            secretBytesCache[secretBase32]?.let { return it.clone() }
            val decoded = try {
                Base32Codec.decode(secretBase32)
            } catch (_: Exception) {
                return ByteArray(0)
            }
            if (decoded.isEmpty()) return ByteArray(0)
            secretBytesCache[secretBase32] = decoded
            return decoded.clone()
        }
    }

    /**
     * 物理覆写并清空内存中的解码密钥缓存与全部线程的 HMAC-Mac 实例及内部密钥状态（在应用上锁或删除账号时调用）。
     */
    fun clearCache() {
        synchronized(cacheLock) {
            for (entry in secretBytesCache.values) {
                Arrays.fill(entry, 0.toByte())
            }
            secretBytesCache.clear()
        }

        val mapsToWipe = synchronized(macRegistryLock) {
            val snapshot = registeredMacMaps.toList()
            registeredMacMaps.clear()
            threadLocalMacMap.remove()
            threadLocalMacMap = newThreadLocalMacMap()
            snapshot
        }

        val zeroKeyBytes = ByteArray(32)
        for (map in mapsToWipe) {
            synchronized(map) {
                for ((algo, mac) in map) {
                    try {
                        mac.init(SecretKeySpec(zeroKeyBytes, algo))
                        mac.reset()
                    } catch (_: Exception) {
                    }
                }
                map.clear()
            }
        }
    }

    internal fun debugCachedSecretCount(): Int = secretBytesCache.size

    internal fun debugCurrentThreadMacCount(): Int {
        val currentMap = threadLocalMacMap.get() ?: return 0
        return synchronized(currentMap) { currentMap.size }
    }

    fun generateForAccount(
        account: TotpAccount,
        timestampSeconds: Long = System.currentTimeMillis() / 1000L
    ): String {
        return if (account.otpType == OtpType.HOTP) {
            generateTotpForCounter(
                secretBase32 = account.secretKey,
                counter = account.counter,
                digits = account.digits,
                algorithm = account.algorithm
            )
        } else {
            generateTotp(
                secretBase32 = account.secretKey,
                timestampSeconds = timestampSeconds,
                periodSeconds = account.period,
                digits = account.digits,
                algorithm = account.algorithm
            )
        }
    }

    fun generateTotp(
        secretBase32: String,
        timestampSeconds: Long = System.currentTimeMillis() / 1000L,
        periodSeconds: Int = 30,
        digits: Int = 6,
        algorithm: String = "HmacSHA1"
    ): String {
        val secretBytes = getDecodedSecretCopy(secretBase32)
        return try {
            if (secretBytes.isEmpty()) return "------"
            val safePeriod = periodSeconds.coerceAtLeast(1)
            val counter = timestampSeconds / safePeriod
            generateHotp(secretBytes, counter, digits, algorithm)
        } finally {
            Arrays.fill(secretBytes, 0.toByte())
        }
    }

    fun generateTotpForCounter(
        secretBase32: String,
        counter: Long,
        digits: Int = 6,
        algorithm: String = "HmacSHA1"
    ): String {
        val secretBytes = getDecodedSecretCopy(secretBase32)
        return try {
            if (secretBytes.isEmpty()) return "------"
            generateHotp(secretBytes, counter, digits, algorithm)
        } finally {
            Arrays.fill(secretBytes, 0.toByte())
        }
    }

    fun getRemainingSeconds(
        timestampSeconds: Long = System.currentTimeMillis() / 1000L,
        periodSeconds: Int = 30
    ): Int {
        val safePeriod = periodSeconds.coerceAtLeast(1)
        return (safePeriod - (timestampSeconds % safePeriod)).toInt()
    }

    private fun normalizeHmacAlgorithm(rawAlgorithm: String): String {
        return when (rawAlgorithm.trim().uppercase(Locale.US)) {
            "", "SHA1", "HMACSHA1", "HMAC-SHA1", "HMAC-SHA-1" -> "HmacSHA1"
            "SHA256", "HMACSHA256", "HMAC-SHA256", "HMAC-SHA-256" -> "HmacSHA256"
            "SHA512", "HMACSHA512", "HMAC-SHA512", "HMAC-SHA-512" -> "HmacSHA512"
            else -> throw IllegalArgumentException("不支持的 HMAC 算法: $rawAlgorithm")
        }
    }

    fun generateHotp(
        secretBytes: ByteArray,
        counter: Long,
        digits: Int = 6,
        algorithm: String = "HmacSHA1"
    ): String {
        if (secretBytes.isEmpty()) {
            throw IllegalArgumentException("HMAC 密钥字节不能为空")
        }
        val normalizedAlgorithm = normalizeHmacAlgorithm(algorithm)
        val buffer = ByteBuffer.allocate(8).putLong(counter).array()
        val macMap = threadLocalMacMap.get()!!
        val hash = try {
            synchronized(macMap) {
                val mac = macMap.getOrPut(normalizedAlgorithm) {
                    Mac.getInstance(normalizedAlgorithm)
                }
                mac.init(SecretKeySpec(secretBytes, normalizedAlgorithm))
                mac.doFinal(buffer)
            }
        } catch (e: GeneralSecurityException) {
            throw IllegalArgumentException("HMAC 计算初始化失败 ($normalizedAlgorithm)", e)
        }

        val offset = (hash[hash.size - 1].toInt() and 0x0F)
        val binary = ((hash[offset].toInt() and 0x7F) shl 24) or
            ((hash[offset + 1].toInt() and 0xFF) shl 16) or
            ((hash[offset + 2].toInt() and 0xFF) shl 8) or
            (hash[offset + 3].toInt() and 0xFF)

        val mod = if (digits in 1..9) POW10[digits] else 1_000_000
        val otp = binary % mod
        return otp.toString().padStart(digits, '0')
    }
}
