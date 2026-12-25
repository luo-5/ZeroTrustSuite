package net.zerotrust.ui.nfc

import android.nfc.Tag
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import net.zerotrust.crypto.NfcShamirCodec
import net.zerotrust.crypto.NfcTagHelper
import net.zerotrust.ui.theme.LocalZeroTrustColors

internal sealed class TagExecutionUpdate {
    data class WriteDone(
        val nextIndex: Int,
        val writtenUid: String,
        val status: String
    ) : TagExecutionUpdate()

    data class ShareReadProgress(
        val share: NfcShamirCodec.ParsedShareHeader,
        val status: String
    ) : TagExecutionUpdate()

    data class RestoreNeedPassphrase(
        val share: NfcShamirCodec.ParsedShareHeader,
        val status: String
    ) : TagExecutionUpdate()

    data class RestoreKeyReady(
        val share: NfcShamirCodec.ParsedShareHeader,
        val syncKeyChars: CharArray,
        val status: String
    ) : TagExecutionUpdate()

    data class Info(val status: String) : TagExecutionUpdate()
    data class Error(val status: String) : TagExecutionUpdate()
}

internal suspend fun executeNfcWizardTag(
    tag: Tag,
    operation: NfcWizardOperation,
    appScope: NfcShamirCodec.AppScope,
    encodedShares: List<NfcShamirCodec.EncodedShareCard>,
    currentShareWriteIdx: Int,
    writtenUids: Set<String>,
    enableReversibleWriteProtect: Boolean,
    writeProtectPwdBytes: ByteArray?,
    collectedShares: List<NfcShamirCodec.ParsedShareHeader>
): TagExecutionUpdate {
    return when (operation) {
        NfcWizardOperation.BACKUP_SHAMIR_KEY -> {
            val card = encodedShares.getOrNull(currentShareWriteIdx)
                ?: return TagExecutionUpdate.Info("分片写入已完成")
            val uid = NfcTagHelper.formatTagUid(tag)
            if (encodedShares.size > 1 && uid in writtenUids) {
                return TagExecutionUpdate.Error(
                    "检测到同一张卡片 ($uid)，请换下一张贴纸写入分片 #${card.shareIndex}"
                )
            }
            val writeRes = withContext(Dispatchers.IO) {
                NfcTagHelper.writeExternalRecordAndVerify(
                    tag = tag,
                    domain = NfcShamirCodec.NDEF_DOMAIN,
                    type = NfcShamirCodec.NDEF_TYPE,
                    payload = card.payloadBytes
                )
            }
            when (writeRes) {
                is NfcTagHelper.WriteOutcome.Success -> {
                    if (enableReversibleWriteProtect && writeProtectPwdBytes != null) {
                        val protectRes = withContext(Dispatchers.IO) {
                            NfcTagHelper.configureWritePasswordProtection(tag, writeProtectPwdBytes)
                        }
                        if (protectRes is NfcTagHelper.WriteProtectionOutcome.Error) {
                            return TagExecutionUpdate.Error(
                                "分片 #${card.shareIndex} 已写入并验真，但写保护失败: ${protectRes.message}"
                            )
                        }
                    }
                    val nextIdx = currentShareWriteIdx + 1
                    val msg = if (nextIdx >= encodedShares.size) {
                        "全部 ${encodedShares.size} 张分片卡已完成写入并回读验真。"
                    } else {
                        "分片 #${card.shareIndex}/${card.totalShares} 写入成功 (${writeRes.writtenBytes}B)，请换卡写入分片 #${encodedShares[nextIdx].shareIndex}。"
                    }
                    TagExecutionUpdate.WriteDone(nextIdx, uid, msg)
                }
                is NfcTagHelper.WriteOutcome.InsufficientCapacity -> TagExecutionUpdate.Error(
                    "卡片容量不足：${writeRes.tagInfo.chipHint} 仅 ${writeRes.maxBytes}B，需要 ${writeRes.requiredBytes}B"
                )
                is NfcTagHelper.WriteOutcome.Error -> TagExecutionUpdate.Error(writeRes.message)
            }
        }

        NfcWizardOperation.RESTORE_SHAMIR_KEY -> {
            val readRes = withContext(Dispatchers.IO) {
                NfcTagHelper.readExternalRecord(tag, "${NfcShamirCodec.NDEF_DOMAIN}:${NfcShamirCodec.NDEF_TYPE}")
            }
            when (readRes) {
                is NfcTagHelper.ReadOutcome.Error -> TagExecutionUpdate.Error(readRes.message)
                is NfcTagHelper.ReadOutcome.Success -> {
                    val parsed = try {
                        NfcShamirCodec.parseShareFrame(readRes.payload)
                    } finally {
                        readRes.wipe()
                    }
                    if (parsed.isFailure) {
                        return TagExecutionUpdate.Error(parsed.exceptionOrNull()?.message ?: "分片解析失败")
                    }
                    val header = parsed.getOrThrow()
                    if (header.appScope != appScope) {
                        header.wipe()
                        return TagExecutionUpdate.Error("卡片作用域不匹配：当前卡片属于 ${header.appScope.label}")
                    }
                    val first = collectedShares.firstOrNull()
                    if (first != null && (header.setId != first.setId || header.threshold != first.threshold)) {
                        header.wipe()
                        return TagExecutionUpdate.Error(
                            "分片批次不匹配：已读 ${first.setIdHex()}，当前 ${header.setIdHex()}"
                        )
                    }
                    if (collectedShares.any { it.shareIndex == header.shareIndex }) {
                        header.wipe()
                        return TagExecutionUpdate.Error("分片 #${header.shareIndex} 已读取过，请换另一张卡片")
                    }
                    val updated = collectedShares + header
                    if (updated.size < header.threshold) {
                        TagExecutionUpdate.ShareReadProgress(
                            share = header,
                            status = "已读取分片 #${header.shareIndex}/${header.totalShares}，还需贴入 ${header.threshold - updated.size} 张"
                        )
                    } else {
                        val rec = withContext(Dispatchers.Default) {
                            NfcShamirCodec.reconstructSyncKey(
                                collectedShares = updated,
                                expectedScope = appScope,
                                passphraseChars = null
                            )
                        }
                        when (rec) {
                            is NfcShamirCodec.ReconstructResult.Success -> TagExecutionUpdate.RestoreKeyReady(
                                share = header,
                                syncKeyChars = rec.syncKeyChars,
                                status = "已成功还原同步密钥，请完成二次鉴权后应用。"
                            )
                            is NfcShamirCodec.ReconstructResult.PassphraseRequired -> TagExecutionUpdate.RestoreNeedPassphrase(
                                share = header,
                                status = "已集齐门限分片，请输入 NFC 恢复口令解密。"
                            )
                            is NfcShamirCodec.ReconstructResult.Failure -> {
                                header.wipe()
                                TagExecutionUpdate.Error(rec.reason)
                            }
                        }
                    }
                }
            }
        }

        NfcWizardOperation.CLEAR_WRITE_PROTECTION -> {
            val pwdBytes = writeProtectPwdBytes
                ?: return TagExecutionUpdate.Error("缺少写保护密码")
            val res = withContext(Dispatchers.IO) {
                NfcTagHelper.clearWritePasswordProtection(tag, pwdBytes)
            }
            when (res) {
                is NfcTagHelper.WriteProtectionOutcome.Success -> TagExecutionUpdate.Info(
                    "已解除 ${res.chipName} (${res.uidHex}) 的可逆写保护。"
                )
                is NfcTagHelper.WriteProtectionOutcome.Error -> TagExecutionUpdate.Error(res.message)
            }
        }
    }
}

@Composable
internal fun NfcWizardBottomBar(
    currentStep: NfcWizardStep,
    operation: NfcWizardOperation,
    isBusy: Boolean,
    canProceedStep2: Boolean,
    onPrevious: () -> Unit,
    onNextFromStep1: () -> Unit,
    onNextFromStep2: () -> Unit,
    onFinish: () -> Unit
) {
    val colors = LocalZeroTrustColors.current
    Surface(color = colors.surfaceContainerLow, tonalElevation = 2.dp) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 12.dp),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            if (currentStep != NfcWizardStep.STEP_1_PLAN) {
                OutlinedButton(
                    enabled = !isBusy,
                    onClick = onPrevious,
                    modifier = Modifier.weight(1f)
                ) {
                    Text("上一步")
                }
            }
            when (currentStep) {
                NfcWizardStep.STEP_1_PLAN -> {
                    Button(
                        enabled = !isBusy,
                        onClick = onNextFromStep1,
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(
                            if (operation == NfcWizardOperation.RESTORE_SHAMIR_KEY) {
                                "下一步：开始贴卡恢复"
                            } else {
                                "下一步：安全口令与参数"
                            }
                        )
                    }
                }
                NfcWizardStep.STEP_2_SECURITY -> {
                    Button(
                        enabled = !isBusy && canProceedStep2,
                        onClick = onNextFromStep2,
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("下一步：准备贴卡")
                    }
                }
                NfcWizardStep.STEP_3_TAP_PROGRESS -> {
                    OutlinedButton(
                        enabled = !isBusy,
                        onClick = onFinish,
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("完成并返回")
                    }
                }
            }
        }
    }
}
