package net.zerotrust.crypto

import java.io.Closeable
import java.util.Arrays

/**
 * 自动内存抹零包装器 (Auto-Zeroizing Secure Memory Container)
 * 封装私有敏感 byte[] 数组，禁止外部长期持有原始引用；
 * 在释放或 close() 时强制通过 Arrays.fill(0) 物理覆写内存，并拦截任何销毁后的二次访问。
 */
class SecureBytes(private val bytes: ByteArray) : Closeable {

    private val lock = Any()

    @Volatile
    var isDestroyed: Boolean = false
        private set

    val size: Int
        get() = bytes.size

    val length: Int
        get() = size

    fun copyBytes(): ByteArray = synchronized(lock) {
        check(!isDestroyed) { "SecureBytes has already been destroyed" }
        bytes.clone()
    }

    fun copyData(): ByteArray = copyBytes()

    fun <R> useBytes(block: (ByteArray) -> R): R = synchronized(lock) {
        check(!isDestroyed) { "SecureBytes has already been destroyed" }
        block(bytes)
    }

    override fun close() = synchronized(lock) {
        if (!isDestroyed) {
            isDestroyed = true
            Arrays.fill(bytes, 0.toByte())
        }
    }

    companion object {
        fun <R> use(data: ByteArray, block: (ByteArray) -> R): R {
            val secure = SecureBytes(data)
            return try {
                secure.useBytes(block)
            } finally {
                secure.close()
            }
        }
    }
}
