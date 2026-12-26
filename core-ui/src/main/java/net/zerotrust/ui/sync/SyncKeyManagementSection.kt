package net.zerotrust.ui.sync

import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.foundation.text.KeyboardOptions
import android.widget.Toast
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import net.zerotrust.crypto.SecureClipboard
import net.zerotrust.crypto.SyncKeyStore
import net.zerotrust.ui.components.HardenSensitiveWindow
import net.zerotrust.ui.security.ReAuthAction
import net.zerotrust.ui.theme.LocalZeroTrustColors
import net.zerotrust.ui.theme.MonospaceTabularStyle
import java.util.Arrays

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun SyncKeyManagementSection(
    syncKeyStore: SyncKeyStore,
    keyLength: Int,
    isKeyRevealed: Boolean,
    revealedKeyText: String?,
    customKeyInput: String,
    isBusy: Boolean,
    onCustomKeyInputChange: (String) -> Unit,
    onRequestReAuth: (ReAuthAction, () -> Unit) -> Unit,
    onKeyRevealed: (String) -> Unit,
    onKeyHidden: () -> Unit,
    onKeyUpdated: (String) -> Unit,
    onError: (String) -> Unit
) {
    val context = LocalContext.current
    val colors = LocalZeroTrustColors.current
    var showRotateRiskConfirm by remember { mutableStateOf(false) }

    val customStrength = remember(customKeyInput) {
        if (customKeyInput.isEmpty()) {
            null
        } else {
            val chars = customKeyInput.toCharArray()
            try {
                SyncKeyStore.assessKeyEntropy(chars)
            } finally {
                Arrays.fill(chars, '\u0000')
            }
        }
    }

    Text(
        text = "当前同步主密钥",
        style = MaterialTheme.typography.titleSmall,
        color = colors.textPrimary
    )
    Surface(
        shape = RoundedCornerShape(14.dp),
        color = colors.surfaceContainer,
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = Icons.Rounded.Key,
                contentDescription = null,
                tint = colors.primary,
                modifier = Modifier.size(18.dp)
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = if (isKeyRevealed && revealedKeyText != null) {
                    revealedKeyText
                } else {
                    "*".repeat(keyLength.coerceIn(12, 20))
                },
                style = MonospaceTabularStyle.copy(
                    fontSize = MaterialTheme.typography.bodyMedium.fontSize
                ),
                color = colors.textPrimary,
                modifier = Modifier.weight(1f)
            )
            IconButton(
                onClick = {
                    if (isKeyRevealed) {
                        onKeyHidden()
                    } else {
                        onRequestReAuth(ReAuthAction.VIEW_OR_COPY_SYNC_KEY) {
                            try {
                                val chars = syncKeyStore.getOrCreateKeyChars()
                                try {
                                    onKeyRevealed(String(chars))
                                } finally {
                                    Arrays.fill(chars, '\u0000')
                                }
                            } catch (e: SecurityException) {
                                onError(e.message ?: "同步密钥硬件访问受限")
                            }
                        }
                    }
                }
            ) {
                Icon(
                    imageVector = if (isKeyRevealed) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                    contentDescription = if (isKeyRevealed) "隐藏密钥" else "查看密钥"
                )
            }
            IconButton(
                onClick = {
                    onRequestReAuth(ReAuthAction.VIEW_OR_COPY_SYNC_KEY) {
                        try {
                            val chars = syncKeyStore.getOrCreateKeyChars()
                            try {
                                SecureClipboard.copySensitiveText(
                                    context = context,
                                    label = "ZeroTrustSyncKey",
                                    sensitiveText = String(chars),
                                    autoClearSeconds = 60
                                )
                            } finally {
                                Arrays.fill(chars, '\u0000')
                            }
                            Toast.makeText(context, "同步密钥已复制（60 秒后自动清理）", Toast.LENGTH_SHORT).show()
                        } catch (e: SecurityException) {
                            onError(e.message ?: "同步密钥硬件访问受限")
                        }
                    }
                }
            ) {
                Icon(
                    imageVector = Icons.Rounded.ContentCopy,
                    contentDescription = "复制同步密钥",
                    tint = colors.primary
                )
            }
        }
    }

    OutlinedTextField(
        value = customKeyInput,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
        visualTransformation = PasswordVisualTransformation(),
        onValueChange = onCustomKeyInputChange,
        label = { Text("设置自定义同步密钥（至少 ${SyncKeyStore.MIN_CUSTOM_KEY_LENGTH} 位）") },
        enabled = !isBusy,
        singleLine = true,
        modifier = Modifier.fillMaxWidth()
    )

    if (customStrength != null) {
        val trimmedLen = customKeyInput.trim().length
        val strengthColor = when (customStrength) {
            SyncKeyStore.KeyStrength.WEAK -> colors.danger
            SyncKeyStore.KeyStrength.MODERATE -> colors.warning
            SyncKeyStore.KeyStrength.STRONG,
            SyncKeyStore.KeyStrength.CRYPTO_GRADE -> colors.success
        }
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            LinearProgressIndicator(
                progress = { customStrength.scorePercent / 100f },
                color = strengthColor,
                modifier = Modifier.fillMaxWidth()
            )
            Text(
                text = if (trimmedLen < SyncKeyStore.MIN_CUSTOM_KEY_LENGTH) {
                    "长度不足：还需至少 ${SyncKeyStore.MIN_CUSTOM_KEY_LENGTH - trimmedLen} 位字符"
                } else {
                    "熵值强度评估: ${customStrength.label} (${customStrength.scorePercent}%)"
                },
                style = MonospaceTabularStyle.copy(
                    fontSize = MaterialTheme.typography.bodySmall.fontSize
                ),
                color = strengthColor
            )
        }
    }

    FlowRow(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        val canApplyCustom = customKeyInput.trim().length >= SyncKeyStore.MIN_CUSTOM_KEY_LENGTH &&
            customStrength != null &&
            customStrength.ordinal >= SyncKeyStore.KeyStrength.MODERATE.ordinal
        FilledTonalButton(
            enabled = !isBusy && canApplyCustom,
            onClick = {
                onRequestReAuth(ReAuthAction.REPLACE_OR_ROTATE_SYNC_KEY) {
                    val chars = customKeyInput.toCharArray()
                    val result = try {
                        syncKeyStore.saveCustomKey(chars)
                    } finally {
                        Arrays.fill(chars, '\u0000')
                    }
                    result.onSuccess {
                        onKeyUpdated("自定义同步密钥已保存并加密")
                    }.onFailure { err ->
                        onError(err.message ?: "保存自定义密钥失败")
                    }
                }
            }
        ) {
            Text("应用自定义密钥")
        }

        OutlinedButton(
            enabled = !isBusy,
            onClick = { showRotateRiskConfirm = true },
            colors = ButtonDefaults.outlinedButtonColors(contentColor = colors.danger)
        ) {
            Icon(
                imageVector = Icons.Rounded.Refresh,
                contentDescription = null,
                modifier = Modifier.size(16.dp)
            )
            Spacer(modifier = Modifier.width(6.dp))
            Text("轮换 / 生成全新 120-bit 同步密钥")
        }
    }

    if (showRotateRiskConfirm) {
        AlertDialog(
            onDismissRequest = { showRotateRiskConfirm = false },
            containerColor = colors.surface,
            title = {
                HardenSensitiveWindow()
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Warning,
                        contentDescription = null,
                        tint = colors.danger
                    )
                    Text("确认轮换全新 120-bit 同步密钥？", color = colors.danger)
                }
            },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "高危操作提示：轮换后会生成全新随机密钥并切换云端分桶标识（VaultId）。",
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.textPrimary
                    )
                    Text(
                        text = "旧密钥加密的云端历史版本与 .ztbak 备份将无法用新密钥解密。请确保已备份旧密钥，并在轮换后重新同步并更新其他设备密钥。",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.textSecondary
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        showRotateRiskConfirm = false
                        onRequestReAuth(ReAuthAction.REPLACE_OR_ROTATE_SYNC_KEY) {
                            try {
                                syncKeyStore.rotateRandomKey()
                                onKeyUpdated("已生成全新 120-bit 高熵同步密钥，请及时同步至其他设备")
                            } catch (e: SecurityException) {
                                onError(e.message ?: "轮换同步密钥失败")
                            }
                        }
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = colors.danger,
                        contentColor = colors.onPrimary
                    )
                ) {
                    Text("鉴权并轮换")
                }
            },
            dismissButton = {
                TextButton(onClick = { showRotateRiskConfirm = false }) {
                    Text("取消")
                }
            }
        )
    }
}
