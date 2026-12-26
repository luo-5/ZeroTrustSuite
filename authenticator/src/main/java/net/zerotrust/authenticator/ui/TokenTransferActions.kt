package net.zerotrust.authenticator.ui

import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import net.zerotrust.ui.components.HardenSensitiveWindow
import net.zerotrust.ui.security.PassphraseInputSheet
import net.zerotrust.ui.security.ReAuthAction
import net.zerotrust.ui.security.SecretInputMode
import net.zerotrust.ui.theme.LocalZeroTrustColors

@Composable
internal fun TokenTransferActions(
    state: AuthUiState,
    files: AuthDocumentTransfer,
    requireReAuth: (ReAuthAction, () -> Unit) -> Unit,
    onExport: () -> Unit
) {
    val colors = LocalZeroTrustColors.current
    var confirm by remember { mutableStateOf(false) }
    Text(
        "推荐导出 .ztbak 加密备份。导入时也可选择 Aegis、2FAS 或 Ente 标准 URI 文件。",
        style = MaterialTheme.typography.bodySmall, color = colors.textSecondary
    )
    TextButton(
        enabled = !state.isSyncing && state.accounts.any { !it.isTrashed },
        onClick = { confirm = true }
    ) { Text("导出标准 URI 列表 (.txt)") }
    if (confirm) {
        AlertDialog(
            onDismissRequest = { confirm = false },
            title = {
                HardenSensitiveWindow()
                Text("确认导出明文密钥")
            },
            text = {
                Text("文件将包含 ${state.accounts.count { !it.isTrashed }} 个令牌的密钥。任何能读取文件的人都能生成验证码。请仅用于离线迁移，完成后删除文件。")
            },
            confirmButton = {
                TextButton(onClick = {
                    confirm = false
                    requireReAuth(ReAuthAction.EXPORT_PLAIN_URIS, onExport)
                }) { Text("验证身份并导出", color = colors.danger) }
            },
            dismissButton = { TextButton(onClick = { confirm = false }) { Text("取消") } }
        )
    }
    state.migrationPasswordFor?.let { format ->
        PassphraseInputSheet(
            title = "导入 ${format.title} 备份",
            subtitle = "输入原备份口令。解密和去重均在本机完成，写入前会保留可撤销快照。",
            mode = SecretInputMode.PASSPHRASE,
            minLength = 1,
            confirmLabel = "解密并导入",
            isBusy = state.isSyncing,
            errorMessage = state.migrationError,
            onDismiss = files::dismissPassword,
            onSubmit = files::submitPassword
        )
    }
}
