package net.zerotrust.crypto

import java.io.ByteArrayInputStream
import java.io.InputStream
import java.io.OutputStream
import java.util.concurrent.CancellationException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class VaultDocumentIoTest {
    private class PartialRead(data: ByteArray) : ByteArrayInputStream(data) {
        val chunks = mutableSetOf<ByteArray>()
        override fun read(b: ByteArray, off: Int, len: Int): Int {
            chunks.add(b)
            return super.read(b, off, minOf(len, 387))
        }
        fun assertCleared() {
            assertTrue(chunks.isNotEmpty())
            assertTrue(chunks.all { chunk -> chunk.all { it == 0.toByte() } })
        }
    }

    @Test
    fun acceptsShortReadsAndExactLimitAndWipesEveryTemporarySegment() {
        for (size in listOf(0, 1, 8191, 8192, 8193, 22001)) {
            SecureBytes.use(ByteArray(size) { (it + 1).toByte() }) { original ->
                val stream = PartialRead(original)
                SecureBytes.use(VaultDocumentIo.read(stream, 22001)) {
                    assertArrayEquals(original, it)
                    stream.assertCleared()
                }
            }
        }
    }

    @Test
    fun refusesExactlyOneExtraByteAndStalledOrCancelledStreams() {
        SecureBytes.use(ByteArray(22002) { 17 }) { data ->
            val overflow = PartialRead(data)
            assertThrows(IllegalArgumentException::class.java) { VaultDocumentIo.read(overflow, 22001) }
            overflow.assertCleared()
            val late = PartialRead(data)
            assertThrows(CancellationException::class.java) {
                VaultDocumentIo.read(late, data.size) {
                    if (late.available() < 10000) throw CancellationException()
                }
            }
            late.assertCleared()
            assertTrue(late.available() > 0)
        }
        val stalled = object : InputStream() {
            override fun read() = -1
            override fun read(b: ByteArray, off: Int, len: Int) = 0
        }
        assertThrows(IllegalArgumentException::class.java) { VaultDocumentIo.read(stalled, 1024) }
    }

    @Test
    fun lockAfterFirstChunkStopsFurtherWritesAndOwnerWipesPayload() {
        val bytes = ByteArray(22001) { 19 }
        var active = true
        var sent = 0
        val out = object : OutputStream() {
            override fun write(b: Int) = error("unexpected single-byte write")
            override fun write(b: ByteArray, off: Int, len: Int) {
                assertTrue(active)
                sent += len
                active = false
            }
        }
        assertThrows(IllegalStateException::class.java) {
            SecureBytes.use(bytes) { VaultDocumentIo.write(out, it) { check(active) } }
        }
        assertEquals(8192, sent)
        assertTrue(bytes.all { it == 0.toByte() })
    }
}
