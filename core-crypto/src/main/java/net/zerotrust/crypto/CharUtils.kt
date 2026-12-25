package net.zerotrust.crypto

import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.StandardCharsets
import java.util.Arrays

object CharUtils {
    /**
     * 将 CharArray 安全转为 UTF-8 字节数组，避免 String 常量池污染
     */
    fun charsToUtf8Bytes(chars: CharArray): ByteArray {
        val charBuffer = CharBuffer.wrap(chars)
        val byteBuffer: ByteBuffer = StandardCharsets.UTF_8.encode(charBuffer)
        val bytes = ByteArray(byteBuffer.remaining())
        byteBuffer.get(bytes)
        // 抹除临时 ByteBuffer 中的数据
        Arrays.fill(byteBuffer.array(), 0.toByte())
        return bytes
    }

    /**
     * 将 UTF-8 字节数组安全解码为可抹零 CharArray，避免 String 滞留堆内存
     */
    fun utf8BytesToChars(bytes: ByteArray): CharArray {
        val byteBuffer = ByteBuffer.wrap(bytes)
        val charBuffer = StandardCharsets.UTF_8.decode(byteBuffer)
        val chars = CharArray(charBuffer.remaining())
        charBuffer.get(chars)
        if (charBuffer.hasArray()) {
            Arrays.fill(charBuffer.array(), '\u0000')
        }
        return chars
    }

    /**
     * 去除 CharArray 首尾空白并返回一个新的截断副本（原数组不受影响）
     */
    fun trimChars(chars: CharArray): CharArray {
        var start = 0
        var end = chars.size
        while (start < end && chars[start] <= ' ') start++
        while (end > start && chars[end - 1] <= ' ') end--
        return chars.copyOfRange(start, end)
    }
}
