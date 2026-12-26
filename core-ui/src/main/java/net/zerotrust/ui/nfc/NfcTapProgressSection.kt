package net.zerotrust.ui.nfc

import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Nfc
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import net.zerotrust.crypto.NfcShamirCodec
import net.zerotrust.ui.components.BadgeTone
import net.zerotrust.ui.components.SectionCard
import net.zerotrust.ui.components.SecurityStatusBadge
import net.zerotrust.ui.theme.LocalZeroTrustColors
import net.zerotrust.ui.theme.MonospaceTabularStyle

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun NfcTapProgressSection(
    operation: NfcWizardOperation,
    isBusy: Boolean,
    isAwaitingTag: Boolean,
    statusText: String,
    isStatusError: Boolean,
    encodedShares: List<NfcShamirCodec.EncodedShareCard>,
    currentShareWriteIdx: Int,
    enableReversibleWriteProtect: Boolean,
    collectedShares: List<NfcShamirCodec.ParsedShareHeader>,
    restoreNeedsPassphrase: Boolean,
    restorePassphrase: String,
    hasPendingRecoveredKey: Boolean,
    pendingRecoveredKeyLength: Int,
    onRestorePassphraseChange: (String) -> Unit,
    onSubmitRestorePassphrase: () -> Unit,
    onResetCollectedShares: () -> Unit,
    onRequestApplyRecoveredKey: () -> Unit,
    onRestartWriteFlow: () -> Unit
) {
    val colors = LocalZeroTrustColors.current

    SectionCard(
        title = "步骤 3：实时贴卡交互进度",
        subtitle = if (isAwaitingTag) "NFC 监听已开启，请将卡片紧贴手机背面感应区保持 1 秒" else operation.title,
        icon = Icons.Rounded.Nfc
    ) {
        if (isAwaitingTag) {
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = colors.primaryContainer,
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Nfc,
                        contentDescription = null,
                        tint = colors.onPrimaryContainer
                    )
                    Text(
                        text = when (operation) {
                            NfcWizardOperation.BACKUP_SHAMIR_KEY -> {
                                val nextCard = encodedShares.getOrNull(currentShareWriteIdx)
                                if (nextCard != null) {
                                    "等待贴入第 ${nextCard.shareIndex} / ${nextCard.totalShares} 张 NFC 卡片"
                                } else {
                                    "写入流程已就绪"
                                }
                            }
                            NfcWizardOperation.RESTORE_SHAMIR_KEY -> {
                                "请贴入同批次 Shamir 分片卡"
                            }
                            NfcWizardOperation.CLEAR_WRITE_PROTECTION -> {
                                "请贴入需要解除写保护的 NTAG21x 卡片"
                            }
                        },
                        style = MaterialTheme.typography.titleSmall,
                        color = colors.onPrimaryContainer
                    )
                }
            }
        }

        if (operation == NfcWizardOperation.BACKUP_SHAMIR_KEY && encodedShares.isNotEmpty()) {
            val total = encodedShares.size
            LinearProgressIndicator(
                progress = { currentShareWriteIdx.toFloat() / total.toFloat() },
                modifier = Modifier.fillMaxWidth()
            )
            Text(
                text = "写入进度：$currentShareWriteIdx / $total 张" +
                    if (enableReversibleWriteProtect) "（写入后自动配置可逆写保护）" else "",
                style = MonospaceTabularStyle.copy(
                    fontSize = MaterialTheme.typography.bodySmall.fontSize
                ),
                color = colors.textSecondary
            )
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                encodedShares.forEachIndexed { idx, card ->
                    val done = idx < currentShareWriteIdx
                    val current = idx == currentShareWriteIdx
                    SecurityStatusBadge(
                        label = if (done) "分片 #${card.shareIndex} 已验真" else "分片 #${card.shareIndex}",
                        tone = when {
                            done -> BadgeTone.SUCCESS
                            current -> BadgeTone.INFO
                            else -> BadgeTone.WARNING
                        },
                        useMonospace = true
                    )
                }
            }
            if (currentShareWriteIdx >= total) {
                OutlinedButton(
                    onClick = onRestartWriteFlow,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("重新制作一套分片卡")
                }
            }
        }

        if (operation == NfcWizardOperation.RESTORE_SHAMIR_KEY) {
            if (collectedShares.isNotEmpty()) {
                val first = collectedShares.first()
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = colors.surfaceContainer,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Text(
                            text = "批次 ${first.setIdHex()} · 已集齐 ${collectedShares.size} / ${first.threshold} 张（总 ${first.totalShares} 张）",
                            style = MonospaceTabularStyle.copy(
                                fontSize = MaterialTheme.typography.titleSmall.fontSize
                            ),
                            color = colors.textPrimary
                        )
                        Text(
                            text = "已读分片编号：" + collectedShares.joinToString(", ") { "#${it.shareIndex}" },
                            style = MonospaceTabularStyle.copy(
                                fontSize = MaterialTheme.typography.bodySmall.fontSize
                            ),
                            color = colors.textSecondary
                        )
                    }
                }
            }

            if (restoreNeedsPassphrase && !hasPendingRecoveredKey) {
                OutlinedTextField(
                    value = restorePassphrase,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
                    onValueChange = onRestorePassphraseChange,
                    label = { Text("输入制作卡片时设置的恢复口令") },
                    enabled = !isBusy,
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    modifier = Modifier.fillMaxWidth()
                )
                Button(
                    onClick = onSubmitRestorePassphrase,
                    enabled = !isBusy && restorePassphrase.isNotBlank(),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("验证口令并重构同步密钥")
                }
            }

            if (hasPendingRecoveredKey) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = colors.successContainer,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.VerifiedUser,
                                contentDescription = null,
                                tint = colors.onSuccessContainer
                            )
                            Text(
                                text = "已成功重构同步密钥（共 $pendingRecoveredKeyLength 位字符）",
                                style = MaterialTheme.typography.titleSmall,
                                color = colors.onSuccessContainer
                            )
                        }
                        Text(
                            text = "覆盖本机已有同步密钥前需先通过二次身份验证，以防止未经授权替换密钥。",
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.onSuccessContainer
                        )
                        Button(
                            onClick = onRequestApplyRecoveredKey,
                            enabled = !isBusy,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("二次验证并应用同步密钥")
                        }
                    }
                }
            }

            if (collectedShares.isNotEmpty() && !hasPendingRecoveredKey) {
                TextButton(onClick = onResetCollectedShares) {
                    Text("清空已读分片重新刷卡")
                }
            }
        }

        if (isBusy) {
            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
        }

        if (statusText.isNotBlank()) {
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = if (isStatusError) colors.dangerContainer else colors.surfaceContainer,
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        imageVector = if (isStatusError) Icons.Rounded.ErrorOutline else Icons.Rounded.CheckCircle,
                        contentDescription = null,
                        tint = if (isStatusError) colors.onDangerContainer else colors.success,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(2.dp))
                    Text(
                        text = statusText,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (isStatusError) colors.onDangerContainer else colors.textPrimary
                    )
                }
            }
        }
    }
}
