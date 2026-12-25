package net.zerotrust.crypto

import android.app.Activity
import android.content.Context
import android.nfc.NdefMessage
import android.nfc.NdefRecord
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.Ndef
import android.nfc.tech.NdefFormatable
import java.io.IOException
import java.util.Arrays

/**
 * ZeroTrustSuite 前台 NFC 读写、容量校验与可逆写保护引擎
 */
object NfcTagHelper {

    data class TagInfo(
        val uidHex: String,
        val maxNdefBytes: Int,
        val chipHint: String,
        val isWritable: Boolean
    )

    sealed class WriteOutcome {
        data class Success(val writtenBytes: Int, val tagInfo: TagInfo) : WriteOutcome()
        data class InsufficientCapacity(
            val requiredBytes: Int,
            val maxBytes: Int,
            val tagInfo: TagInfo
        ) : WriteOutcome()
        data class Error(val message: String) : WriteOutcome()
    }

    sealed class ReadOutcome {
        data class Success(
            val externalType: String,
            val payload: ByteArray,
            val tagInfo: TagInfo
        ) : ReadOutcome() {
            fun wipe() {
                Arrays.fill(payload, 0.toByte())
            }
        }
        data class Error(val message: String) : ReadOutcome()
    }

    sealed class WriteProtectionOutcome {
        data class Success(val chipName: String, val uidHex: String) : WriteProtectionOutcome()
        data class Error(val message: String) : WriteProtectionOutcome()
    }

    internal data class Ntag21xLayout(
        val chipName: String,
        val firstUserPage: Int,
        val dynamicLockPage: Int,
        val cfg0Page: Int,
        val cfg1Page: Int,
        val pwdPage: Int,
        val packPage: Int
    )

    fun isNfcSupported(context: Context): Boolean = NfcAdapter.getDefaultAdapter(context) != null

    fun isNfcEnabled(context: Context): Boolean = NfcAdapter.getDefaultAdapter(context)?.isEnabled == true

    fun enableReaderMode(
        activity: Activity,
        onTagDiscovered: (Tag) -> Unit
    ): Boolean {
        val adapter = NfcAdapter.getDefaultAdapter(activity) ?: return false
        if (!adapter.isEnabled) return false
        val flags = NfcAdapter.FLAG_READER_NFC_A or
            NfcAdapter.FLAG_READER_NFC_B or
            NfcAdapter.FLAG_READER_NFC_F or
            NfcAdapter.FLAG_READER_NFC_V
        adapter.enableReaderMode(activity, { tag -> onTagDiscovered(tag) }, flags, null)
        return true
    }

    fun disableReaderMode(activity: Activity) {
        try {
            NfcAdapter.getDefaultAdapter(activity)?.disableReaderMode(activity)
        } catch (_: Exception) {
        }
    }

    fun formatTagUid(tag: Tag): String =
        tag.id?.joinToString(":") { "%02X".format(it) } ?: "UNKNOWN"

    fun guessChipHint(maxNdefBytes: Int): String = when {
        maxNdefBytes in 120..160 -> "NTAG213 (${maxNdefBytes}B)"
        maxNdefBytes in 480..540 -> "NTAG215 (${maxNdefBytes}B)"
        maxNdefBytes in 840..920 -> "NTAG216 (${maxNdefBytes}B)"
        maxNdefBytes > 920 -> "大容量 NFC 卡 (${maxNdefBytes}B)"
        maxNdefBytes > 0 -> "NFC 标签 (${maxNdefBytes}B)"
        else -> "未格式化 NFC 标签"
    }

    fun writeExternalRecordAndVerify(
        tag: Tag,
        domain: String,
        type: String,
        payload: ByteArray
    ): WriteOutcome {
        val record = NdefRecord.createExternal(domain, type, payload)
        val message = NdefMessage(arrayOf(record))
        val messageBytes = message.toByteArray()
        val uidHex = formatTagUid(tag)
        val expectedExternalType = "$domain:$type"

        val ndef = Ndef.get(tag)
        if (ndef != null) {
            return writeExistingNdef(ndef, message, messageBytes.size, uidHex, expectedExternalType, payload)
        }

        val formatable = NdefFormatable.get(tag)
        if (formatable != null) {
            return formatAndVerifyTag(
                tag = tag,
                formatable = formatable,
                message = message,
                messageBytes = messageBytes,
                uidHex = uidHex,
                expectedExternalType = expectedExternalType,
                payload = payload
            )
        }

        return WriteOutcome.Error("不支持的 NFC 卡片类型（需要支持 NDEF 的 NTAG213/215/216 等标准芯片）")
    }

    private fun writeExistingNdef(
        ndef: Ndef,
        message: NdefMessage,
        requiredBytes: Int,
        uidHex: String,
        expectedExternalType: String,
        payload: ByteArray
    ): WriteOutcome {
        return try {
            ndef.connect()
            val maxSize = ndef.maxSize
            val tagInfo = TagInfo(
                uidHex = uidHex,
                maxNdefBytes = maxSize,
                chipHint = guessChipHint(maxSize),
                isWritable = ndef.isWritable
            )
            if (!ndef.isWritable) {
                return WriteOutcome.Error("该卡片已被永久锁定为只读 (${tagInfo.chipHint})，无法写入")
            }
            if (requiredBytes > maxSize) {
                return WriteOutcome.InsufficientCapacity(
                    requiredBytes = requiredBytes,
                    maxBytes = maxSize,
                    tagInfo = tagInfo
                )
            }
            ndef.writeNdefMessage(message)
            if (!verifyNdefReadBack(ndef, expectedExternalType, payload)) {
                WriteOutcome.Error("写入后回读校验不一致，请将卡片紧贴手机 NFC 区域保持 1 秒再重试")
            } else {
                WriteOutcome.Success(writtenBytes = requiredBytes, tagInfo = tagInfo)
            }
        } catch (e: IOException) {
            WriteOutcome.Error("NFC 通信中断（请紧贴卡片勿移开）: ${e.message ?: "IO 错误"}")
        } catch (e: Exception) {
            WriteOutcome.Error("NFC 写入失败: ${e.message ?: e.javaClass.simpleName}")
        } finally {
            try {
                ndef.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun formatAndVerifyTag(
        tag: Tag,
        formatable: NdefFormatable,
        message: NdefMessage,
        messageBytes: ByteArray,
        uidHex: String,
        expectedExternalType: String,
        payload: ByteArray
    ): WriteOutcome {
        val requiredBytes = messageBytes.size
        try {
            formatable.connect()
            formatable.format(message)
        } catch (e: Exception) {
            return WriteOutcome.Error(
                "格式化并写入空白 NFC 卡失败（可能容量不足）: ${e.message ?: e.javaClass.simpleName}"
            )
        } finally {
            try {
                formatable.close()
            } catch (_: Exception) {
            }
        }

        val postNdef = Ndef.get(tag)
        if (postNdef != null) {
            return try {
                postNdef.connect()
                val postMaxSize = postNdef.maxSize
                val tagInfo = TagInfo(
                    uidHex = uidHex,
                    maxNdefBytes = if (postMaxSize > 0) postMaxSize else requiredBytes,
                    chipHint = if (postMaxSize > 0) guessChipHint(postMaxSize) else "新格式化 NFC 卡",
                    isWritable = postNdef.isWritable
                )
                if (!verifyNdefReadBack(postNdef, expectedExternalType, payload)) {
                    WriteOutcome.Error("空白卡格式化后回读校验不一致，请将卡片紧贴手机 NFC 区域保持 1 秒再重试")
                } else {
                    WriteOutcome.Success(writtenBytes = requiredBytes, tagInfo = tagInfo)
                }
            } catch (e: IOException) {
                WriteOutcome.Error("格式化后回读校验中断（请保持贴紧 1 秒）: ${e.message ?: "IO 错误"}")
            } catch (e: Exception) {
                WriteOutcome.Error("格式化后回读校验失败: ${e.message ?: e.javaClass.simpleName}")
            } finally {
                try {
                    postNdef.close()
                } catch (_: Exception) {
                }
            }
        }

        // 真实 Android 上 Discovery-time Tag 不可变，format() 后 Ndef.get(tag) 恒为 null：
        // 尝试通过 MifareUltralight / NfcA 从第 4 页物理回读 Type-2 NDEF TLV 字节精确比对；
        // 严禁在未完成物理回读验证时静默返回 Success（fail-closed）。
        if (NfcType2Readback.verifyFormattedMessageBytes(tag, messageBytes)) {
            val verifiedInfo = TagInfo(
                uidHex = uidHex,
                maxNdefBytes = requiredBytes,
                chipHint = "新格式化 NFC 卡 (物理回读已验证)",
                isWritable = true
            )
            return WriteOutcome.Success(writtenBytes = requiredBytes, tagInfo = verifiedInfo)
        }

        return WriteOutcome.Error(
            "空白卡已格式化写入，但未能完成底层物理回读校验。请将卡片移开后重新贴紧手机 NFC 区域进行校验或再次写入"
        )
    }

    fun readExternalRecord(
        tag: Tag,
        expectedExternalType: String
    ): ReadOutcome {
        val uidHex = formatTagUid(tag)
        val ndef = Ndef.get(tag)
            ?: return ReadOutcome.Error("该卡片未格式化为 NDEF，不含 ZeroTrust 备份数据")

        return try {
            ndef.connect()
            val maxSize = ndef.maxSize
            val tagInfo = TagInfo(
                uidHex = uidHex,
                maxNdefBytes = maxSize,
                chipHint = guessChipHint(maxSize),
                isWritable = ndef.isWritable
            )
            val msg = ndef.ndefMessage ?: ndef.cachedNdefMessage
                ?: return ReadOutcome.Error("该卡片为空（${tagInfo.chipHint}），未发现备份数据")

            val payload = extractMatchingPayload(msg, expectedExternalType)
                ?: return ReadOutcome.Error("该卡片不含预期类型的 ZeroTrust 数据（期望 $expectedExternalType，实际检测到 ${tagInfo.chipHint}）")

            ReadOutcome.Success(
                externalType = expectedExternalType,
                payload = payload,
                tagInfo = tagInfo
            )
        } catch (e: IOException) {
            ReadOutcome.Error("NFC 读取中断（请保持贴紧 1 秒）: ${e.message ?: "IO 错误"}")
        } catch (e: Exception) {
            ReadOutcome.Error("NFC 读取失败: ${e.message ?: e.javaClass.simpleName}")
        } finally {
            try {
                ndef.close()
            } catch (_: Exception) {
            }
        }
    }

    fun configureWritePasswordProtection(
        tag: Tag,
        pwdBytes: ByteArray,
        packBytes: ByteArray = NfcNtag21xProtector.DEFAULT_NTAG_PACK
    ): WriteProtectionOutcome = NfcNtag21xProtector.configureWritePasswordProtection(tag, pwdBytes, packBytes)

    fun clearWritePasswordProtection(
        tag: Tag,
        pwdBytes: ByteArray
    ): WriteProtectionOutcome = NfcNtag21xProtector.clearWritePasswordProtection(tag, pwdBytes)

    internal fun resolveNtag21xLayout(versionResp: ByteArray): Ntag21xLayout? =
        NfcNtag21xProtector.resolveNtag21xLayout(versionResp)

    internal fun isSafeConfigPage(page: Int, layout: Ntag21xLayout): Boolean =
        NfcNtag21xProtector.isSafeConfigPage(page, layout)

    private fun verifyNdefReadBack(
        ndef: Ndef,
        expectedExternalType: String,
        expectedPayload: ByteArray
    ): Boolean {
        val readBack = try {
            ndef.ndefMessage
        } catch (_: Exception) {
            null
        }
        val verifiedPayload = extractMatchingPayload(readBack, expectedExternalType) ?: return false
        return try {
            verifiedPayload.contentEquals(expectedPayload)
        } finally {
            Arrays.fill(verifiedPayload, 0.toByte())
        }
    }

    private fun extractMatchingPayload(message: NdefMessage?, expectedExternalType: String): ByteArray? {
        if (message == null) return null
        for (record in message.records) {
            if (record.tnf == NdefRecord.TNF_EXTERNAL_TYPE) {
                val typeStr = String(record.type, Charsets.US_ASCII)
                if (typeStr.equals(expectedExternalType, ignoreCase = true)) {
                    return record.payload.copyOf()
                }
            }
        }
        return null
    }
}
