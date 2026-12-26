package net.zerotrust.authenticator.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import net.zerotrust.authenticator.AuthSecurityPreferences
import net.zerotrust.authenticator.TotpAccount
import net.zerotrust.authenticator.ui.sheets.AccountActionsBottomSheet
import net.zerotrust.authenticator.ui.sheets.AddMethodBottomSheet
import net.zerotrust.authenticator.ui.sheets.AddOrEditAccountSheet
import net.zerotrust.authenticator.ui.sheets.MigrationQrExportSheet
import net.zerotrust.authenticator.ui.sheets.SingleQrExportSheet
import net.zerotrust.crypto.PinAttemptLimiter
import net.zerotrust.ui.components.HardenSensitiveWindow
import net.zerotrust.ui.security.PassphraseInputSheet
import net.zerotrust.ui.security.ReAuthAction
import net.zerotrust.ui.security.SecretInputMode
import java.util.Arrays

@Composable
internal fun MountActiveAuthSheet(
    uiState: AuthUiState,
    filteredAccounts: List<TotpAccount>,
    viewModel: AuthenticatorViewModel,
    onScanQr: () -> Unit,
    onPickGallery: () -> Unit,
    onRequestSingleQrExport: (TotpAccount) -> Unit
) {
    when (val sheet = uiState.activeSheet) {
        AuthSheet.None -> Unit
        AuthSheet.AddMethod -> AddMethodBottomSheet(
            onScanQr = onScanQr,
            onPickGallery = onPickGallery,
            onManualInput = { viewModel.openSheet(AuthSheet.AddOrEdit(null)) },
            onDismiss = viewModel::dismissSheet
        )
        is AuthSheet.AccountActions -> {
            val idx = filteredAccounts.indexOfFirst { it.id == sheet.accountId }
            val account = filteredAccounts.getOrNull(idx)
            if (account != null) {
                val unfiltered = uiState.searchQuery.isBlank() && filteredAccounts.size == uiState.accounts.count { !it.isTrashed }
                val canMoveUp = unfiltered && idx > 0 && filteredAccounts[idx - 1].isPinned == account.isPinned
                val canMoveDown = unfiltered && idx < filteredAccounts.lastIndex && filteredAccounts[idx + 1].isPinned == account.isPinned
                AccountActionsBottomSheet(
                    account = account,
                    canMoveUp = canMoveUp,
                    canMoveDown = canMoveDown,
                    onEdit = { viewModel.openSheet(AuthSheet.AddOrEdit(account)) },
                    onTogglePin = { viewModel.togglePin(account) },
                    onMoveUp = { viewModel.moveAccount(account.id, moveUp = true) },
                    onMoveDown = { viewModel.moveAccount(account.id, moveUp = false) },
                    onRequestExportQr = { onRequestSingleQrExport(account) },
                    onDeleteConfirmed = { viewModel.deleteAccount(account.id) },
                    onDismiss = viewModel::dismissSheet
                )
            }
        }
        is AuthSheet.AddOrEdit -> AddOrEditAccountSheet(
            editingAccount = sheet.editingAccount,
            onSave = { acc ->
                if (sheet.editingAccount != null) viewModel.updateAccount(acc) else viewModel.saveAccount(acc)
            },
            onDismiss = viewModel::dismissSheet
        )
        is AuthSheet.SingleQrExport -> SingleQrExportSheet(
            account = sheet.account,
            onCopiedMessage = viewModel::postMessage,
            onDismiss = viewModel::dismissSheet
        )
        AuthSheet.MigrationQrExport -> MigrationQrExportSheet(
            accounts = uiState.accounts.filterNot { it.isTrashed },
            onCopiedMessage = viewModel::postMessage,
            onDismiss = viewModel::dismissSheet
        )
    }
}

@Composable
internal fun PendingIntentImportDialog(
    pendingCount: Int,
    previewItems: List<String>,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = {
            HardenSensitiveWindow()
            Text("确认导入外部 2FA 令牌")
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Text(
                    text = "检测到外部链接传入 $pendingCount 个验证器账号，请确认来源可信后再导入：",
                    style = MaterialTheme.typography.bodyMedium
                )
                previewItems.forEach { line ->
                    Text(text = line, style = MaterialTheme.typography.bodySmall)
                }
                if (pendingCount > previewItems.size) {
                    Text(
                        text = "其余 ${pendingCount - previewItems.size} 个账号将在确认后一并导入",
                        style = MaterialTheme.typography.bodySmall
                    )
                }
            }
        },
        confirmButton = {
            Button(onClick = onConfirm) { Text("确认导入") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("取消") }
        }
    )
}

@Composable
internal fun PinReAuthFallbackSheet(
    action: ReAuthAction,
    pinAttemptLimiter: PinAttemptLimiter? = null,
    onVerifyPin: suspend (CharArray) -> Boolean,
    onVerified: () -> Unit,
    onDismiss: () -> Unit
) {
    val scope = rememberCoroutineScope()
    var pinBusy by remember { mutableStateOf(false) }
    var pinError by remember { mutableStateOf<String?>(null) }

    PassphraseInputSheet(
        title = action.promptTitle,
        subtitle = "请输入安全 PIN 码完成验证",
        mode = SecretInputMode.NUMERIC_PIN,
        minLength = AuthSecurityPreferences.MIN_PIN_LENGTH,
        pinAttemptLimiter = pinAttemptLimiter,
        confirmLabel = "验证继续",
        isBusy = pinBusy,
        errorMessage = pinError,
        onDismiss = onDismiss,
        onSubmit = { pinChars ->
            pinBusy = true
            pinError = null
            scope.launch {
                val ok = try {
                    onVerifyPin(pinChars)
                } finally {
                    Arrays.fill(pinChars, '\u0000')
                }
                pinBusy = false
                if (ok) {
                    onVerified()
                } else {
                    pinError = "PIN 码校验失败，请重试"
                }
            }
        }
    )
}
