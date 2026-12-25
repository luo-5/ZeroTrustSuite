package net.zerotrust.crypto

import java.io.ByteArrayOutputStream
import java.util.Arrays

/**
 * 可物理抹零的 ByteArrayOutputStream：
 * 在 close() 或显式调用 wipe() 时清零内部受保护缓冲区 buf 并重置 count，
 * 避免序列化敏感密钥/TOTP/Shamir 数据后在 JVM 堆上残留明文副本。
 */
class WipeableByteArrayOutputStream(initialSize: Int = 64) : ByteArrayOutputStream(initialSize) {

    @Synchronized
    fun wipe() {
        Arrays.fill(buf, 0.toByte())
        count = 0
    }

    @Synchronized
    fun toByteArrayAndWipe(): ByteArray {
        val result = toByteArray()
        wipe()
        return result
    }

    override fun close() {
        try {
            wipe()
        } finally {
            super.close()
        }
    }
}
