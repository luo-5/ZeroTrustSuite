package net.zerotrust.ui.sync

import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import net.zerotrust.sync.RelayApiClient
import net.zerotrust.ui.security.ReAuthAction
import net.zerotrust.ui.theme.LocalZeroTrustColors
import java.util.Arrays

@Composable
internal fun RelayEndpointConfigSection(
    serverUrl: String,
    defaultServerUrl: String,
    editedUrl: String,
    hasRelayAdmissionKey: Boolean,
    relayKeyInput: String,
    showRelayKeyPlain: Boolean,
    isBusy: Boolean,
    onRequestReAuth: (ReAuthAction, () -> Unit) -> Unit,
    onEditedUrlChange: (String) -> Unit,
    onRelayKeyInputChange: (String) -> Unit,
    onToggleRelayKeyVisibility: () -> Unit,
    onResetDefaultServerUrl: () -> String,
    onSaveServerUrl: (String) -> Result<String>,
    onSaveRelayAdmissionKey: (CharArray?) -> Unit,
    onFeedback: (String, Boolean) -> Unit
) {
    val colors = LocalZeroTrustColors.current

    Text(
        text = "自定义盲中继地址",
        style = MaterialTheme.typography.titleSmall,
        color = colors.textPrimary
    )
    OutlinedTextField(
        value = editedUrl,
        onValueChange = onEditedUrlChange,
        label = { Text("服务器同步接口 (HTTPS)") },
        leadingIcon = { Icon(Icons.Rounded.Dns, contentDescription = null) },
        enabled = !isBusy,
        singleLine = true,
        modifier = Modifier.fillMaxWidth()
    )
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End)
    ) {
        TextButton(
            enabled = !isBusy && serverUrl != defaultServerUrl,
            onClick = {
                onRequestReAuth(ReAuthAction.MODIFY_RELAY_CONFIG) {
                    onEditedUrlChange(onResetDefaultServerUrl())
                    onFeedback("已恢复默认中继服务器地址", false)
                }
            }
        ) {
            Text("恢复默认")
        }
        FilledTonalButton(
            enabled = !isBusy,
            onClick = {
                onRequestReAuth(ReAuthAction.MODIFY_RELAY_CONFIG) {
                    onSaveServerUrl(editedUrl).onSuccess { saved ->
                        onEditedUrlChange(saved)
                        onFeedback("中继服务器地址已保存", false)
                    }.onFailure { err ->
                        onFeedback(err.message ?: "服务器地址不合法", true)
                    }
                }
            }
        ) {
            Text("保存地址")
        }
    }

    Text(
        text = "中继准入密钥 (${RelayApiClient.HEADER_RELAY_KEY}，可选)",
        style = MaterialTheme.typography.titleSmall,
        color = colors.textPrimary
    )
    OutlinedTextField(
        value = relayKeyInput,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
        onValueChange = onRelayKeyInputChange,
        label = {
            Text(if (hasRelayAdmissionKey) "已配置准入密钥（输入以更新）" else "输入服务端准入密钥")
        },
        enabled = !isBusy,
        singleLine = true,
        visualTransformation = if (showRelayKeyPlain) {
            VisualTransformation.None
        } else {
            PasswordVisualTransformation()
        },
        trailingIcon = {
            IconButton(onClick = onToggleRelayKeyVisibility) {
                Icon(
                    imageVector = if (showRelayKeyPlain) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                    contentDescription = null
                )
            }
        },
        modifier = Modifier.fillMaxWidth()
    )
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End)
    ) {
        if (hasRelayAdmissionKey) {
            TextButton(
                enabled = !isBusy,
                onClick = {
                    onRequestReAuth(ReAuthAction.MODIFY_RELAY_CONFIG) {
                        onSaveRelayAdmissionKey(null)
                        onRelayKeyInputChange("")
                        onFeedback("已清除中继准入密钥", false)
                    }
                }
            ) {
                Text("清除")
            }
        }
        FilledTonalButton(
            enabled = !isBusy && relayKeyInput.isNotBlank(),
            onClick = {
                onRequestReAuth(ReAuthAction.MODIFY_RELAY_CONFIG) {
                    val chars = relayKeyInput.trim().toCharArray()
                    try {
                        onSaveRelayAdmissionKey(chars)
                    } finally {
                        Arrays.fill(chars, '\u0000')
                    }
                    onRelayKeyInputChange("")
                    onFeedback("中继准入密钥已更新", false)
                }
            }
        ) {
            Text("保存准入密钥")
        }
    }
}
