package net.zerotrust.crypto

import android.nfc.Tag
import android.nfc.tech.MifareUltralight
import android.nfc.tech.NfcA
import java.io.IOException
import java.util.Arrays

/**
 * Type-2 NFC 标签（NTAG213/215/216 / Ultralight）底层物理页回读与 NDEF TLV 解析器。
 * 解决 Android Discovery-time Tag 不可变导致 NdefFormatable.format() 后 Ndef.get(tag) 恒为 null 的问题，
 * 直接从第 4 页（用户数据起始页）物理回读并精确比对 NDEF 字节，严格 fail-closed。
 */
internal object NfcType2Readback {

    private const val TYPE2_FIRST_USER_PAGE = 0x04
    private const val TYPE2_PAGE_BYTES = 4
    private const val TYPE2_READ_PAGES_PER_CMD = 4
    private const val TYPE2_CMD_READ: Byte = 0x30
    private const val MAX_USER_MEM_BYTES = 1024 // 覆盖 NTAG216 (888B) 并防止越界死循环

    private const val TLV_NULL: Int = 0x00
    private const val TLV_NDEF_MESSAGE: Int = 0x03
    private const val TLV_TERMINATOR: Int = 0xFE

    /**
     * 通过 MifareUltralight 或 NfcA 从第 4 页起物理回读用户区并精确比对 expectedMessageBytes。
     * 返回 true 仅当物理回读出的 NDEF TLV 负载与 expectedMessageBytes 100% 逐字节一致。
     */
    fun verifyFormattedMessageBytes(tag: Tag, expectedMessageBytes: ByteArray): Boolean {
        if (expectedMessageBytes.isEmpty()) return false
        val targetReadBytes = (expectedMessageBytes.size + 32).coerceAtMost(MAX_USER_MEM_BYTES)

        val rawFromUl = readUserMemoryViaMifareUltralight(tag, targetReadBytes)
        if (rawFromUl != null) {
            return verifyExtractedTlvMatches(rawFromUl, expectedMessageBytes)
        }

        val rawFromNfcA = readUserMemoryViaNfcA(tag, targetReadBytes)
        if (rawFromNfcA != null) {
            return verifyExtractedTlvMatches(rawFromNfcA, expectedMessageBytes)
        }

        return false
    }

    private fun verifyExtractedTlvMatches(rawUserMemory: ByteArray, expectedMessageBytes: ByteArray): Boolean {
        var extracted: ByteArray? = null
        return try {
            extracted = parseType2NdefTlvMessageBytes(rawUserMemory)
            extracted != null && extracted.contentEquals(expectedMessageBytes)
        } finally {
            Arrays.fill(rawUserMemory, 0.toByte())
            extracted?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    private fun readUserMemoryViaMifareUltralight(tag: Tag, minBytesToRead: Int): ByteArray? {
        val ul = MifareUltralight.get(tag) ?: return null
        val out = WipeableByteArrayOutputStream(minBytesToRead)
        return try {
            ul.connect()
            var page = TYPE2_FIRST_USER_PAGE
            while (out.size() < minBytesToRead && page <= 0xFF) {
                val block = try {
                    ul.readPages(page)
                } catch (e: IOException) {
                    if (out.size() > 0) break else throw e
                }
                if (block == null || block.size < TYPE2_PAGE_BYTES) break
                out.write(block, 0, block.size)
                page += TYPE2_READ_PAGES_PER_CMD
            }
            if (out.size() == 0) null else out.toByteArrayAndWipe()
        } catch (_: Exception) {
            null
        } finally {
            out.close()
            try {
                ul.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun readUserMemoryViaNfcA(tag: Tag, minBytesToRead: Int): ByteArray? {
        val nfcA = NfcA.get(tag) ?: return null
        val out = WipeableByteArrayOutputStream(minBytesToRead)
        return try {
            nfcA.connect()
            var page = TYPE2_FIRST_USER_PAGE
            while (out.size() < minBytesToRead && page <= 0xFF) {
                val block = try {
                    nfcA.transceive(byteArrayOf(TYPE2_CMD_READ, page.toByte()))
                } catch (e: IOException) {
                    if (out.size() > 0) break else throw e
                }
                if (block == null || block.size < TYPE2_PAGE_BYTES) break
                out.write(block, 0, block.size)
                page += TYPE2_READ_PAGES_PER_CMD
            }
            if (out.size() == 0) null else out.toByteArrayAndWipe()
        } catch (_: Exception) {
            null
        } finally {
            out.close()
            try {
                nfcA.close()
            } catch (_: Exception) {
            }
        }
    }

    /**
     * 解析 NFC Forum Type 2 Tag 用户存储区（从第 4 页起始）中的首个 NDEF Message TLV (0x03)。
     * 支持 1 字节长度 (< 0xFF) 与 3 字节长度 (0xFF + 16-bit Big-Endian)，自动跳过 NULL/Lock/Memory TLV。
     */
    internal fun parseType2NdefTlvMessageBytes(userMemory: ByteArray): ByteArray? {
        var idx = 0
        while (idx < userMemory.size) {
            val tag = userMemory[idx++].toInt() and 0xFF
            when (tag) {
                TLV_NULL -> continue
                TLV_TERMINATOR -> return null
                else -> {
                    if (idx >= userMemory.size) return null
                    val firstLen = userMemory[idx++].toInt() and 0xFF
                    val length = if (firstLen == 0xFF) {
                        if (idx + 2 > userMemory.size) return null
                        val hi = userMemory[idx++].toInt() and 0xFF
                        val lo = userMemory[idx++].toInt() and 0xFF
                        (hi shl 8) or lo
                    } else {
                        firstLen
                    }
                    if (length < 0 || idx + length > userMemory.size) return null
                    if (tag == TLV_NDEF_MESSAGE) {
                        return userMemory.copyOfRange(idx, idx + length)
                    }
                    idx += length
                }
            }
        }
        return null
    }
}
