package net.zerotrust.ui.nfc

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import net.zerotrust.crypto.NfcShamirCodec
import net.zerotrust.ui.components.SectionCard
import net.zerotrust.ui.theme.LocalZeroTrustColors
import net.zerotrust.ui.theme.MonospaceTabularStyle

@Composable
fun NfcStep2ParamsSection(
    operation: NfcWizardOperation,
    selectedThreshold: Int,
    selectedTotalShares: Int,
    estimatedNdefBytes: Int,
    usePassphraseHardening: Boolean,
    passphrase: String,
    passphraseConfirm: String,
    enableReversibleWriteProtect: Boolean,
    writeProtectPassword: String,
    writeProtectPasswordConfirm: String,
    validationResult: NfcValidationResult,
    onTogglePassphraseHardening: (Boolean) -> Unit,
    onPassphraseChange: (String) -> Unit,
    onPassphraseConfirmChange: (String) -> Unit,
    onToggleReversibleWriteProtect: (Boolean) -> Unit,
    onWriteProtectPasswordChange: (String) -> Unit,
    onWriteProtectPasswordConfirmChange: (String) -> Unit
) {
    val colors = LocalZeroTrustColors.current

    SectionCard(
        title = "步骤 2：安全口令与参数",
        subtitle = "配置口令加固、容量校验与可逆写保护",
        icon = Icons.Rounded.Lock
    ) {
        when (operation) {
            NfcWizardOperation.RESTORE_SHAMIR_KEY -> {
                Text(
                    text = "恢复流程将自动识别分片批次、门限 k-of-n 与是否受口令加固，无需提前配置参数。",
                    style = MaterialTheme.typography.bodyMedium,
                    color = colors.textSecondary
                )
            }

            NfcWizardOperation.CLEAR_WRITE_PROTECTION -> {
                Text(
                    text = "输入此前配置 NTAG21x 可逆写保护时设定的密码，验证 PWD_AUTH 后即可恢复写权限。",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.textSecondary
                )
                OutlinedTextField(
                    value = writeProtectPassword,
                    onValueChange = onWriteProtectPasswordChange,
                    label = { Text("原写保护密码（至少 4 位）") },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        autoCorrectEnabled = false
                    ),
                    modifier = Modifier.fillMaxWidth()
                )
            }

            NfcWizardOperation.BACKUP_SHAMIR_KEY -> {
                val fitsNtag213 = estimatedNdefBytes <= NfcShamirCodec.NTAG213_MAX_NDEF_BYTES
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = if (fitsNtag213) colors.successContainer else colors.warningContainer,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(
                            imageVector = if (fitsNtag213) Icons.Rounded.CheckCircle else Icons.Rounded.Warning,
                            contentDescription = null,
                            tint = if (fitsNtag213) colors.onSuccessContainer else colors.onWarningContainer,
                            modifier = Modifier.size(18.dp)
                        )
                        Text(
                            text = if (fitsNtag213) {
                                "预计单卡占用 $estimatedNdefBytes / ${NfcShamirCodec.NTAG213_MAX_NDEF_BYTES} B，NTAG213 及以上芯片可写入"
                            } else {
                                "预计单卡占用 $estimatedNdefBytes B，超出 NTAG213 上限，请使用 NTAG215/216"
                            },
                            style = MonospaceTabularStyle.copy(
                                fontSize = MaterialTheme.typography.bodySmall.fontSize
                            ),
                            color = if (fitsNtag213) colors.onSuccessContainer else colors.onWarningContainer
                        )
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Argon2id + AEAD 口令加固",
                            style = MaterialTheme.typography.titleSmall,
                            color = colors.textPrimary
                        )
                        Text(
                            text = if (selectedThreshold == 1) {
                                "1-of-1 单卡备份必须启用恢复口令，严禁明文裸卡"
                            } else {
                                "凑齐 $selectedThreshold 张卡（共 $selectedTotalShares 张）后仍需输入恢复口令方可解密"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.textSecondary
                        )
                    }
                    Switch(
                        checked = usePassphraseHardening,
                        onCheckedChange = onTogglePassphraseHardening
                    )
                }

                if (selectedThreshold == 1 && !usePassphraseHardening) {
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = colors.dangerContainer,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Row(
                            modifier = Modifier.padding(12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.ErrorOutline,
                                contentDescription = null,
                                tint = colors.onDangerContainer
                            )
                            Text(
                                text = "已拦截危险配置：不允许制作 1-of-1 免口令裸卡。请开启上方口令加固或回到上一步选择 k >= 2 门限。",
                                style = MaterialTheme.typography.bodySmall,
                                color = colors.onDangerContainer
                            )
                        }
                    }
                }

                if (usePassphraseHardening) {
                    OutlinedTextField(
                        value = passphrase,
                        onValueChange = onPassphraseChange,
                        label = { Text("NFC 恢复口令（至少 ${NfcShamirCodec.MIN_PASSPHRASE_LENGTH} 位）") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Password,
                            autoCorrectEnabled = false
                        ),
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = passphraseConfirm,
                        onValueChange = onPassphraseConfirmChange,
                        label = { Text("再次确认恢复口令") },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Password,
                            autoCorrectEnabled = false
                        ),
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = colors.surfaceContainer,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Checkbox(
                                checked = enableReversibleWriteProtect,
                                onCheckedChange = onToggleReversibleWriteProtect
                            )
                            Spacer(modifier = Modifier.width(4.dp))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "启用 NTAG21x 可逆写保护 (PWD_AUTH)",
                                    style = MaterialTheme.typography.titleSmall,
                                    color = colors.textPrimary
                                )
                                Text(
                                    text = "仅保护写入防误覆写，保持 NDEF 读取免密；保留 CFGLCK=0 可随时凭密码解除，绝不烧毁一次性锁位。",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = colors.textSecondary
                                )
                            }
                        }

                        if (enableReversibleWriteProtect) {
                            OutlinedTextField(
                                value = writeProtectPassword,
                                onValueChange = onWriteProtectPasswordChange,
                                label = { Text("写保护密码（至少 4 位）") },
                                singleLine = true,
                                visualTransformation = PasswordVisualTransformation(),
                                keyboardOptions = KeyboardOptions(
                                    keyboardType = KeyboardType.Password,
                                    autoCorrectEnabled = false
                                ),
                                modifier = Modifier.fillMaxWidth()
                            )
                            OutlinedTextField(
                                value = writeProtectPasswordConfirm,
                                onValueChange = onWriteProtectPasswordConfirmChange,
                                label = { Text("确认写保护密码") },
                                singleLine = true,
                                visualTransformation = PasswordVisualTransformation(),
                                keyboardOptions = KeyboardOptions(
                                    keyboardType = KeyboardType.Password,
                                    autoCorrectEnabled = false
                                ),
                                modifier = Modifier.fillMaxWidth()
                            )
                        }
                    }
                }
            }
        }

        if (validationResult is NfcValidationResult.Invalid) {
            Text(
                text = validationResult.reason,
                style = MaterialTheme.typography.bodySmall,
                color = colors.danger
            )
        }
    }
}
