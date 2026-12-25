package net.zerotrust.crypto

import android.nfc.Tag
import android.nfc.tech.NfcA
import java.io.IOException
import java.util.Arrays

internal object NfcNtag21xProtector {

    private const val NTAG_CMD_GET_VERSION: Byte = 0x60
    private const val NTAG_CMD_READ: Byte = 0x30
    private const val NTAG_CMD_WRITE: Byte = 0xA2.toByte()
    private const val NTAG_CMD_PWD_AUTH: Byte = 0x1B
    private const val NTAG_AUTH0_PROTECT_USER_START: Byte = 0x04
    private const val NTAG_AUTH0_DISABLED: Byte = 0xFF.toByte()
    private const val NTAG_ACCESS_WRITE_ONLY_REVERSIBLE: Byte = 0x00
    private const val NTAG_ACCESS_CFGLCK_MASK = 0x40
    private const val NTAG_WRITE_ACK: Byte = 0x0A
    val DEFAULT_NTAG_PACK = byteArrayOf(0x5A, 0x54)

    fun configureWritePasswordProtection(
        tag: Tag,
        pwdBytes: ByteArray,
        packBytes: ByteArray = DEFAULT_NTAG_PACK
    ): NfcTagHelper.WriteProtectionOutcome {
        if (pwdBytes.size != 4) {
            return NfcTagHelper.WriteProtectionOutcome.Error("NTAG21x 写保护密码必须为精确 4 字节")
        }
        if (packBytes.size != 2) {
            return NfcTagHelper.WriteProtectionOutcome.Error("NTAG21x PACK 应答码必须为精确 2 字节")
        }
        val uidHex = NfcTagHelper.formatTagUid(tag)
        val nfcA = NfcA.get(tag)
            ?: return NfcTagHelper.WriteProtectionOutcome.Error("不支持的 NFC 卡片类型：仅支持 ISO 14443-3A (NfcA) NTAG213/215/216 芯片")

        val pwdCmd = ByteArray(6)
        val packCmd = ByteArray(6)
        return try {
            nfcA.connect()
            val versionResp = try {
                nfcA.transceive(byteArrayOf(NTAG_CMD_GET_VERSION))
            } catch (_: Exception) {
                return NfcTagHelper.WriteProtectionOutcome.Error("该 NFC 标签不支持 NTAG21x GET_VERSION 指令，无法配置可逆写保护")
            }
            val layout = resolveNtag21xLayout(versionResp)
                ?: return NfcTagHelper.WriteProtectionOutcome.Error("未识别的 NFC 芯片型号，仅支持原厂兼容 NTAG213/215/216 写保护")

            val cfgPages = nfcA.transceive(byteArrayOf(NTAG_CMD_READ, layout.cfg0Page.toByte()))
            if (cfgPages.size < 8) {
                return NfcTagHelper.WriteProtectionOutcome.Error("读取 ${layout.chipName} 配置页失败，已中止写保护配置")
            }
            val cfg1Access = cfgPages[4].toInt() and 0xFF
            if ((cfg1Access and NTAG_ACCESS_CFGLCK_MASK) != 0) {
                return NfcTagHelper.WriteProtectionOutcome.Error("${layout.chipName} 配置页已被永久锁定 (CFGLCK=1)，无法修改写保护")
            }

            writeSafeConfigPage(
                nfcA, layout, layout.pwdPage, pwdCmd,
                pwdBytes[0], pwdBytes[1], pwdBytes[2], pwdBytes[3]
            )
            writeSafeConfigPage(
                nfcA, layout, layout.packPage, packCmd,
                packBytes[0], packBytes[1], 0x00, 0x00
            )
            writeSafeConfigPage(
                nfcA, layout, layout.cfg1Page, ByteArray(6),
                NTAG_ACCESS_WRITE_ONLY_REVERSIBLE, cfgPages[5], cfgPages[6], cfgPages[7]
            )
            writeSafeConfigPage(
                nfcA, layout, layout.cfg0Page, ByteArray(6),
                cfgPages[0], cfgPages[1], cfgPages[2], NTAG_AUTH0_PROTECT_USER_START
            )

            // 写完后回读核验 CFG0/CFG1 确实生效
            val verifiedCfg = nfcA.transceive(byteArrayOf(NTAG_CMD_READ, layout.cfg0Page.toByte()))
            if (verifiedCfg.size < 8 ||
                verifiedCfg[3] != NTAG_AUTH0_PROTECT_USER_START ||
                verifiedCfg[4] != NTAG_ACCESS_WRITE_ONLY_REVERSIBLE
            ) {
                return NfcTagHelper.WriteProtectionOutcome.Error(
                    "${layout.chipName} 写保护配置页回读核验不一致，请紧贴卡片重试"
                )
            }

            NfcTagHelper.WriteProtectionOutcome.Success(chipName = layout.chipName, uidHex = uidHex)
        } catch (e: IOException) {
            NfcTagHelper.WriteProtectionOutcome.Error("配置 NFC 写保护中断（请紧贴卡片勿移开）: ${e.message ?: "IO 错误"}")
        } catch (e: Exception) {
            NfcTagHelper.WriteProtectionOutcome.Error("配置 NFC 写保护失败: ${e.message ?: e.javaClass.simpleName}")
        } finally {
            Arrays.fill(pwdCmd, 0.toByte())
            Arrays.fill(packCmd, 0.toByte())
            try {
                nfcA.close()
            } catch (_: Exception) {
            }
        }
    }

    fun clearWritePasswordProtection(
        tag: Tag,
        pwdBytes: ByteArray
    ): NfcTagHelper.WriteProtectionOutcome {
        if (pwdBytes.size != 4) {
            return NfcTagHelper.WriteProtectionOutcome.Error("NTAG21x 写保护密码必须为精确 4 字节")
        }
        val uidHex = NfcTagHelper.formatTagUid(tag)
        val nfcA = NfcA.get(tag)
            ?: return NfcTagHelper.WriteProtectionOutcome.Error("不支持的 NFC 卡片类型：仅支持 ISO 14443-3A (NfcA) NTAG213/215/216 芯片")

        val authCmd = byteArrayOf(NTAG_CMD_PWD_AUTH, pwdBytes[0], pwdBytes[1], pwdBytes[2], pwdBytes[3])
        return try {
            nfcA.connect()
            val versionResp = try {
                nfcA.transceive(byteArrayOf(NTAG_CMD_GET_VERSION))
            } catch (_: Exception) {
                return NfcTagHelper.WriteProtectionOutcome.Error("该 NFC 标签不支持 NTAG21x GET_VERSION 指令")
            }
            val layout = resolveNtag21xLayout(versionResp)
                ?: return NfcTagHelper.WriteProtectionOutcome.Error("未识别的 NFC 芯片型号，仅支持 NTAG213/215/216")

            val packResp = try {
                nfcA.transceive(authCmd)
            } catch (_: Exception) {
                return NfcTagHelper.WriteProtectionOutcome.Error("NFC 写保护口令校验失败（密码不匹配或卡片移开）")
            }
            if (packResp.size < 2) {
                return NfcTagHelper.WriteProtectionOutcome.Error("NFC 写保护口令校验未通过")
            }

            val cfgPages = nfcA.transceive(byteArrayOf(NTAG_CMD_READ, layout.cfg0Page.toByte()))
            if (cfgPages.size < 8) {
                return NfcTagHelper.WriteProtectionOutcome.Error("读取 ${layout.chipName} 配置页失败")
            }
            val cfg1Access = cfgPages[4].toInt() and 0xFF
            if ((cfg1Access and NTAG_ACCESS_CFGLCK_MASK) != 0) {
                return NfcTagHelper.WriteProtectionOutcome.Error("${layout.chipName} 配置页已被永久锁定 (CFGLCK=1)，无法解除")
            }

            writeSafeConfigPage(
                nfcA, layout, layout.cfg0Page, ByteArray(6),
                cfgPages[0], cfgPages[1], cfgPages[2], NTAG_AUTH0_DISABLED
            )
            writeSafeConfigPage(
                nfcA, layout, layout.cfg1Page, ByteArray(6),
                NTAG_ACCESS_WRITE_ONLY_REVERSIBLE, cfgPages[5], cfgPages[6], cfgPages[7]
            )
            writeSafeConfigPage(
                nfcA, layout, layout.pwdPage, ByteArray(6),
                0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte(), 0xFF.toByte()
            )
            writeSafeConfigPage(
                nfcA, layout, layout.packPage, ByteArray(6),
                0x00, 0x00, 0x00, 0x00
            )

            // 解除后回读核验 CFG0(AUTH0=0xFF) 与 CFG1(ACCESS=0x00) 确实生效
            val verifiedCfg = nfcA.transceive(byteArrayOf(NTAG_CMD_READ, layout.cfg0Page.toByte()))
            if (verifiedCfg.size < 8 ||
                verifiedCfg[3] != NTAG_AUTH0_DISABLED ||
                verifiedCfg[4] != NTAG_ACCESS_WRITE_ONLY_REVERSIBLE
            ) {
                return NfcTagHelper.WriteProtectionOutcome.Error(
                    "${layout.chipName} 解除写保护后配置页回读核验不一致，请紧贴卡片重试"
                )
            }

            NfcTagHelper.WriteProtectionOutcome.Success(chipName = layout.chipName, uidHex = uidHex)
        } catch (e: IOException) {
            NfcTagHelper.WriteProtectionOutcome.Error("解除 NFC 写保护中断（请紧贴卡片勿移开）: ${e.message ?: "IO 错误"}")
        } catch (e: Exception) {
            NfcTagHelper.WriteProtectionOutcome.Error("解除 NFC 写保护失败: ${e.message ?: e.javaClass.simpleName}")
        } finally {
            Arrays.fill(authCmd, 0.toByte())
            try {
                nfcA.close()
            } catch (_: Exception) {
            }
        }
    }

    fun resolveNtag21xLayout(versionResp: ByteArray): NfcTagHelper.Ntag21xLayout? {
        if (versionResp.size < 8) return null
        // 严格核验 NXP (0x04) + NTAG (0x04) + 50pF 子型 (0x02, 排除 NTAG I2C 0x05) + 主版本 (0x01)
        if (versionResp[1] != 0x04.toByte() ||
            versionResp[2] != 0x04.toByte() ||
            versionResp[3] != 0x02.toByte() ||
            versionResp[4] != 0x01.toByte()
        ) return null
        return when (versionResp[6].toInt() and 0xFF) {
            0x0F -> NfcTagHelper.Ntag21xLayout("NTAG213", 0x04, 0x28, 0x29, 0x2A, 0x2B, 0x2C)
            0x11 -> NfcTagHelper.Ntag21xLayout("NTAG215", 0x04, 0x82, 0x83, 0x84, 0x85, 0x86)
            0x13 -> NfcTagHelper.Ntag21xLayout("NTAG216", 0x04, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6)
            else -> null
        }
    }

    fun isSafeConfigPage(page: Int, layout: NfcTagHelper.Ntag21xLayout): Boolean {
        if (page <= 0x03 || page == layout.dynamicLockPage) return false
        return page == layout.cfg0Page ||
            page == layout.cfg1Page ||
            page == layout.pwdPage ||
            page == layout.packPage
    }

    internal fun isValidWriteAck(ack: ByteArray?): Boolean =
        ack != null && ack.size == 1 && ack[0] == NTAG_WRITE_ACK

    private fun writeSafeConfigPage(
        nfcA: NfcA,
        layout: NfcTagHelper.Ntag21xLayout,
        page: Int,
        cmdBuf: ByteArray,
        b0: Byte,
        b1: Byte,
        b2: Byte,
        b3: Byte
    ) {
        check(isSafeConfigPage(page, layout)) {
            "安全拦截：禁止写入受保护的锁位/OTP/CC 页 (page=0x${"%02X".format(page)})"
        }
        cmdBuf[0] = NTAG_CMD_WRITE
        cmdBuf[1] = page.toByte()
        cmdBuf[2] = b0
        cmdBuf[3] = b1
        cmdBuf[4] = b2
        cmdBuf[5] = b3
        try {
            val ack = nfcA.transceive(cmdBuf)
            if (!isValidWriteAck(ack)) {
                throw IOException("NTAG21x 写入页 0x${"%02X".format(page)} 未收到有效 ACK (0x0A)")
            }
        } finally {
            Arrays.fill(cmdBuf, 0.toByte())
        }
    }
}
