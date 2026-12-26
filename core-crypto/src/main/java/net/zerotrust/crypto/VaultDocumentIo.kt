package net.zerotrust.crypto

import java.io.InputStream
import java.io.OutputStream

/** The caller owns the streams. Scratch buffers never outlive the operation. */
object VaultDocumentIo {
    private const val CHUNK = 8 * 1024

    fun read(input: InputStream, limit: Int, checkActive: () -> Unit = {}): ByteArray {
        require(limit > 0)
        val parts = mutableListOf<ByteArray>()
        var total = 0
        try {
            while (true) {
                checkActive()
                if (total == limit) {
                    require(input.read() == -1) { "文件超过允许的大小" }
                    break
                }
                val buffer = ByteArray(minOf(CHUNK, limit - total))
                parts.add(buffer)
                var pos = 0
                while (pos < buffer.size) {
                    checkActive()
                    val count = input.read(buffer, pos, buffer.size - pos)
                    if (count < 0) break
                    require(count in 1..(buffer.size - pos)) { "无法读取完整文件" }
                    pos += count
                    total += count
                }
                if (pos < buffer.size) break
            }
            checkActive()
            val result = ByteArray(total)
            var offset = 0
            for (part in parts) {
                val size = minOf(total - offset, part.size)
                part.copyInto(result, offset, 0, size)
                offset += size
            }
            return result
        } finally {
            parts.forEach { it.fill(0) }
        }
    }

    /** Recheck cancellation after opening the destination and before transferring more data. */
    fun write(output: OutputStream, bytes: ByteArray, checkActive: () -> Unit) {
        var offset = 0
        while (offset < bytes.size) {
            checkActive()
            val length = minOf(CHUNK, bytes.size - offset)
            output.write(bytes, offset, length)
            offset += length
        }
        checkActive()
        output.flush()
    }
}
