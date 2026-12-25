package net.zerotrust.ui.nfc

import net.zerotrust.crypto.CharUtils
import net.zerotrust.crypto.NfcShamirCodec
import java.security.MessageDigest
import java.util.Arrays

enum class NfcWizardStep(
    val stepNumber: Int,
    val title: String
) {
    STEP_1_PLAN(1, "选方案"),
    STEP_2_SECURITY(2, "设安全口令与参数"),
    STEP_3_TAP_PROGRESS(3, "实时贴卡交互进度")
}

enum class NfcWizardOperation(
    val title: String,
    val subtitle: String
) {
    BACKUP_SHAMIR_KEY(
        title = "写入 Shamir 冷备分片卡",
        subtitle = "将同步主密钥拆分为多张 NFC 卡片，适配 NTAG213/215/216"
    ),
    RESTORE_SHAMIR_KEY(
        title = "贴卡拼合恢复同步密钥",
        subtitle = "依次贴齐同一批次任意 k 张分片卡，重构同步主密钥"
    ),
    CLEAR_WRITE_PROTECTION(
        title = "解除 NTAG21x 可逆写保护",
        subtitle = "验证 4 字节写保护密码后恢复卡片可写状态"
    )
}

enum class ShamirPreset(
    val threshold: Int,
    val totalShares: Int,
    val label: String,
    val description: String
) {
    RECOMMENDED_2_OF_3(
        threshold = 2,
        totalShares = 3,
        label = "2-of-3 推荐",
        description = "制作 3 张卡，任意 2 张恢复，丢 1 张不泄密"
    ),
    HIGH_REDUNDANCY_3_OF_5(
        threshold = 3,
        totalShares = 5,
        label = "3-of-5 高容灾",
        description = "制作 5 张卡，任意 3 张恢复，适合异地分散存放"
    ),
    SINGLE_CARD_1_OF_1(
        threshold = 1,
        totalShares = 1,
        label = "1-of-1 单卡",
        description = "单张备份卡，必须开启口令加固以防物理拾取泄密"
    )
}

sealed class NfcValidationResult {
    data object Valid : NfcValidationResult()
    data class Invalid(val reason: String) : NfcValidationResult()
}

object NfcWizardValidator {
    const val MIN_WRITE_PROTECT_PASSWORD_LENGTH = 4

    fun isBareSingleCardBlocked(
        threshold: Int,
        usePassphraseHardening: Boolean,
        passphraseChars: CharArray? = null
    ): Boolean {
        if (threshold != 1) return false
        if (!usePassphraseHardening) return true
        if (passphraseChars == null) return false
        val clean = CharUtils.trimChars(passphraseChars)
        return try {
            clean.isEmpty()
        } finally {
            Arrays.fill(clean, '\u0000')
        }
    }

    fun validateStep2Config(
        operation: NfcWizardOperation,
        threshold: Int,
        totalShares: Int,
        usePassphraseHardening: Boolean,
        passphraseChars: CharArray,
        passphraseConfirmChars: CharArray,
        enableReversibleWriteProtect: Boolean,
        writeProtectPwdChars: CharArray,
        writeProtectPwdConfirmChars: CharArray
    ): NfcValidationResult {
        return when (operation) {
            NfcWizardOperation.RESTORE_SHAMIR_KEY -> NfcValidationResult.Valid

            NfcWizardOperation.CLEAR_WRITE_PROTECTION -> {
                val cleanPwd = CharUtils.trimChars(writeProtectPwdChars)
                try {
                    if (cleanPwd.size < MIN_WRITE_PROTECT_PASSWORD_LENGTH) {
                        NfcValidationResult.Invalid(
                            "请输入至少 $MIN_WRITE_PROTECT_PASSWORD_LENGTH 位写保护密码以解除卡片保护"
                        )
                    } else {
                        NfcValidationResult.Valid
                    }
                } finally {
                    Arrays.fill(cleanPwd, '\u0000')
                }
            }

            NfcWizardOperation.BACKUP_SHAMIR_KEY -> {
                if (threshold !in 1..8) {
                    return NfcValidationResult.Invalid("门限值 k 必须在 1 到 8 之间")
                }
                if (totalShares !in threshold..8) {
                    return NfcValidationResult.Invalid("分片总数 n 必须在 $threshold 到 8 之间")
                }
                if (isBareSingleCardBlocked(threshold, usePassphraseHardening, passphraseChars)) {
                    return NfcValidationResult.Invalid(
                        "安全拦截：禁止 1-of-1 免口令裸卡备份，请开启恢复口令加固或改用 k >= 2 门限方案"
                    )
                }

                if (usePassphraseHardening) {
                    val cleanPass = CharUtils.trimChars(passphraseChars)
                    val cleanConfirm = CharUtils.trimChars(passphraseConfirmChars)
                    try {
                        if (cleanPass.size < NfcShamirCodec.MIN_PASSPHRASE_LENGTH) {
                            return NfcValidationResult.Invalid(
                                "恢复口令至少需要 ${NfcShamirCodec.MIN_PASSPHRASE_LENGTH} 位"
                            )
                        }
                        if (!cleanPass.contentEquals(cleanConfirm)) {
                            return NfcValidationResult.Invalid("两次输入的恢复口令不一致")
                        }
                    } finally {
                        Arrays.fill(cleanPass, '\u0000')
                        Arrays.fill(cleanConfirm, '\u0000')
                    }
                }

                if (enableReversibleWriteProtect) {
                    val cleanWritePwd = CharUtils.trimChars(writeProtectPwdChars)
                    val cleanWriteConfirm = CharUtils.trimChars(writeProtectPwdConfirmChars)
                    try {
                        if (cleanWritePwd.size < MIN_WRITE_PROTECT_PASSWORD_LENGTH) {
                            return NfcValidationResult.Invalid(
                                "NTAG21x 可逆写保护密码至少需要 $MIN_WRITE_PROTECT_PASSWORD_LENGTH 位"
                            )
                        }
                        if (!cleanWritePwd.contentEquals(cleanWriteConfirm)) {
                            return NfcValidationResult.Invalid("两次输入的写保护密码不一致")
                        }
                    } finally {
                        Arrays.fill(cleanWritePwd, '\u0000')
                        Arrays.fill(cleanWriteConfirm, '\u0000')
                    }
                }

                NfcValidationResult.Valid
            }
        }
    }

    fun previousStep(
        current: NfcWizardStep,
        operation: NfcWizardOperation
    ): NfcWizardStep? {
        if (current == NfcWizardStep.STEP_1_PLAN) return null
        if (operation == NfcWizardOperation.RESTORE_SHAMIR_KEY &&
            current == NfcWizardStep.STEP_3_TAP_PROGRESS
        ) {
            return NfcWizardStep.STEP_1_PLAN
        }
        return NfcWizardStep.entries[current.stepNumber - 2]
    }

    fun canAdvanceToStep(
        current: NfcWizardStep,
        target: NfcWizardStep,
        operation: NfcWizardOperation,
        step2Validation: NfcValidationResult,
        nfcReady: Boolean
    ): NfcValidationResult {
        if (target == current) return NfcValidationResult.Valid
        if (target.stepNumber < current.stepNumber) return NfcValidationResult.Valid

        if (target == NfcWizardStep.STEP_3_TAP_PROGRESS) {
            if (!nfcReady) {
                return NfcValidationResult.Invalid("请先开启设备 NFC 功能后再进入贴卡环节")
            }
            if (operation != NfcWizardOperation.RESTORE_SHAMIR_KEY &&
                step2Validation is NfcValidationResult.Invalid
            ) {
                return step2Validation
            }
        }
        return NfcValidationResult.Valid
    }

    fun deriveNtagPwdBytes(pwdChars: CharArray): ByteArray {
        val clean = CharUtils.trimChars(pwdChars)
        require(clean.size >= MIN_WRITE_PROTECT_PASSWORD_LENGTH) {
            "写保护密码至少需要 $MIN_WRITE_PROTECT_PASSWORD_LENGTH 位"
        }
        val utf8 = CharUtils.charsToUtf8Bytes(clean)
        Arrays.fill(clean, '\u0000')
        return try {
            if (utf8.size == 4) {
                utf8.copyOf()
            } else {
                val md = MessageDigest.getInstance("SHA-256")
                md.update("ZT_NTAG21X_PWD_V1:".toByteArray(Charsets.UTF_8))
                md.update(utf8)
                md.digest().copyOfRange(0, 4)
            }
        } finally {
            Arrays.fill(utf8, 0.toByte())
        }
    }
}
