package net.zerotrust.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.ui.unit.dp
import net.zerotrust.ui.theme.LocalZeroTrustColors
import net.zerotrust.ui.theme.MonospaceTabularStyle

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun VaultCorruptionBanner(
    errorMessage: String,
    hasPreOpSnapshot: Boolean,
    snapshotTimestampMs: Long? = null,
    onRestorePreOpSnapshot: () -> Unit,
    onOpenBackupRecovery: () -> Unit,
    onRequestAuthenticatedReset: () -> Unit,
    modifier: Modifier = Modifier
) {
    val colors = LocalZeroTrustColors.current
    var showResetConfirm by remember { mutableStateOf(false) }

    Surface(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        color = colors.dangerContainer
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                verticalAlignment = Alignment.Top,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Surface(
                    shape = CircleShape,
                    color = colors.danger,
                    modifier = Modifier.size(36.dp)
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(
                            imageVector = Icons.Rounded.Warning,
                            contentDescription = null,
                            tint = colors.onPrimary,
                            modifier = Modifier.size(20.dp)
                        )
                    }
                }
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Text(
                        text = "金库数据保护拦截中",
                        style = MaterialTheme.typography.titleSmall,
                        color = colors.onDangerContainer
                    )
                    Text(
                        text = errorMessage,
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.onDangerContainer
                    )
                    if (hasPreOpSnapshot && snapshotTimestampMs != null && snapshotTimestampMs > 0L) {
                        Text(
                            text = "可用前置安全快照时间: ${VaultFormatters.formatTimestamp(snapshotTimestampMs)}",
                            style = MonospaceTabularStyle.copy(
                                fontSize = MaterialTheme.typography.bodySmall.fontSize
                            ),
                            color = colors.onDangerContainer
                        )
                    }
                }
            }

            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                if (hasPreOpSnapshot) {
                    Button(
                        onClick = onRestorePreOpSnapshot,
                        colors = ButtonDefaults.buttonColors(
                            containerColor = colors.surface,
                            contentColor = colors.textPrimary
                        )
                    ) {
                        Text("还原前置快照")
                    }
                }
                OutlinedButton(onClick = onOpenBackupRecovery) {
                    Text("云端/离线恢复", color = colors.onDangerContainer)
                }
                TextButton(onClick = { showResetConfirm = true }) {
                    Icon(
                        imageVector = Icons.Rounded.DeleteForever,
                        contentDescription = null,
                        tint = colors.danger,
                        modifier = Modifier.size(16.dp)
                    )
                    Spacer(modifier = Modifier.width(4.dp))
                    Text("重置损坏金库", color = colors.danger)
                }
            }
        }
    }

    if (showResetConfirm) {
        AlertDialog(
            onDismissRequest = { showResetConfirm = false },
            containerColor = colors.surface,
            title = {
                HardenSensitiveWindow()
                Text(
                    text = "确认重置损坏金库？",
                    style = MaterialTheme.typography.titleLarge,
                    color = colors.danger
                )
            },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "该操作将清除当前无法解密的金库句柄（历史损坏文件已隔离保护至 .corrupt 备份），并初始化为空库。继续前需要完成二次身份鉴权。",
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.textSecondary
                    )
                    Text(
                        text = "若此前未备份同步密钥或 .ztbak 文件，重置后本地未同步条目将无法找回。",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.danger
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        showResetConfirm = false
                        onRequestAuthenticatedReset()
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = colors.danger,
                        contentColor = colors.onPrimary
                    )
                ) {
                    Text("鉴权并重置")
                }
            },
            dismissButton = {
                TextButton(onClick = { showResetConfirm = false }) {
                    Text("取消", color = colors.textSecondary)
                }
            }
        )
    }
}
