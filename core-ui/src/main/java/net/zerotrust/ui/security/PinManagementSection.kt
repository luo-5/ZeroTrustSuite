package net.zerotrust.ui.security

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Password
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.zerotrust.crypto.PinAttemptLimiter
import net.zerotrust.ui.components.BadgeTone
import net.zerotrust.ui.components.HardenSensitiveWindow
import net.zerotrust.ui.components.SectionCard
import net.zerotrust.ui.components.SecurityStatusBadge
import net.zerotrust.ui.theme.LocalZeroTrustColors
import java.util.Arrays

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun PinManagementSection(
    activity: FragmentActivity,
    hasPinConfigured: Boolean,
    pinAttemptLimiter: PinAttemptLimiter? = null,
    onVerifyPin: suspend (CharArray) -> Boolean,
    onSaveNewPin: suspend (CharArray) -> Boolean,
    onClearPin: (suspend () -> Boolean)? = null,
    onRequireReAuth: (ReAuthAction, () -> Unit) -> Unit,
    onFeedback: (String, Boolean) -> Unit
) {
    val colors = LocalZeroTrustColors.current
    val scope = rememberCoroutineScope()

    var showPinSetupDialog by remember { mutableStateOf(false) }
    var showVerifyOldPinSheet by remember { mutableStateOf(false) }
    var pendingAfterOldPin by remember { mutableStateOf<(() -> Unit)?>(null) }
    var verifySheetBusy by remember { mutableStateOf(false) }
    var verifySheetError by remember { mutableStateOf<String?>(null) }

    var showClearConfirm by remember { mutableStateOf(false) }

    fun authorizePinChange(onAuthorized: () -> Unit) {
        if (BiometricReAuthGate.canUseBiometricOrCredential(activity)) {
            onRequireReAuth(ReAuthAction.CHANGE_OR_CLEAR_PIN, onAuthorized)
            return
        }
        if (!hasPinConfigured) {
            onAuthorized()
            return
        }
        pendingAfterOldPin = onAuthorized
        verifySheetError = null
        showVerifyOldPinSheet = true
    }

    SectionCard(
        title = "数字 PIN 码管理",
        subtitle = "采用 Argon2id + 16B 随机盐持久化，配合双时钟指数退避防暴力破解",
        icon = Icons.Rounded.Password,
        headerTrailing = {
            SecurityStatusBadge(
                label = if (hasPinConfigured) "已设置" else "未设置",
                tone = if (hasPinConfigured) BadgeTone.SUCCESS else BadgeTone.INFO
            )
        }
    ) {
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            FilledTonalButton(
                onClick = {
                    authorizePinChange { showPinSetupDialog = true }
                }
            ) {
                Text(if (hasPinConfigured) "修改数字 PIN" else "设置数字 PIN")
            }

            if (hasPinConfigured && onClearPin != null) {
                OutlinedButton(
                    onClick = { showClearConfirm = true },
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = colors.danger)
                ) {
                    Text("清除 PIN 码")
                }
            }
        }
    }

    if (showVerifyOldPinSheet) {
        PassphraseInputSheet(
            title = "验证当前数字 PIN 码",
            subtitle = "请输入原 PIN 码以继续修改或清除操作",
            mode = SecretInputMode.NUMERIC_PIN,
            minLength = 4,
            confirmLabel = "验证继续",
            isBusy = verifySheetBusy,
            errorMessage = verifySheetError,
            pinAttemptLimiter = pinAttemptLimiter,
            onDismiss = {
                showVerifyOldPinSheet = false
                pendingAfterOldPin = null
                verifySheetError = null
            },
            onSubmit = { pinChars ->
                verifySheetBusy = true
                verifySheetError = null
                scope.launch {
                    val ok = try {
                        withContext(Dispatchers.Default) { onVerifyPin(pinChars) }
                    } finally {
                        Arrays.fill(pinChars, '\u0000')
                    }
                    verifySheetBusy = false
                    if (ok) {
                        val cb = pendingAfterOldPin
                        showVerifyOldPinSheet = false
                        pendingAfterOldPin = null
                        cb?.invoke()
                    } else {
                        val st = pinAttemptLimiter?.checkLockoutState()
                        verifySheetError = if (st != null && st.isLockedOut) "尝试次数过多，已进入防暴力破解冷却" else "当前 PIN 码校验失败"
                    }
                }
            }
        )
    }

    if (showPinSetupDialog) {
        PinSetupDialog(
            isChanging = hasPinConfigured,
            onDismiss = { showPinSetupDialog = false },
            onSaveNewPin = onSaveNewPin,
            onSaved = {
                showPinSetupDialog = false
                onFeedback("数字 PIN 码已采用 Argon2id 加密保存", false)
            },
            onError = { msg -> onFeedback(msg, true) }
        )
    }

    if (showClearConfirm && onClearPin != null) {
        AlertDialog(
            onDismissRequest = { showClearConfirm = false },
            containerColor = colors.surface,
            title = {
                HardenSensitiveWindow()
                Text("确认清除数字 PIN 码？", color = colors.danger)
            },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState())
                ) {
                    Text(
                        text = "清除后将仅依赖系统生物识别或锁屏凭据解锁，继续前需完成身份验证。",
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.textSecondary
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        showClearConfirm = false
                        authorizePinChange {
                            scope.launch {
                                val ok = withContext(Dispatchers.Default) { onClearPin() }
                                if (ok) {
                                    onFeedback("数字 PIN 码已清除", false)
                                } else {
                                    onFeedback("清除 PIN 码失败", true)
                                }
                            }
                        }
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = colors.danger,
                        contentColor = colors.onPrimary
                    )
                ) {
                    Text("验证并清除")
                }
            },
            dismissButton = {
                TextButton(onClick = { showClearConfirm = false }) {
                    Text("取消")
                }
            }
        )
    }
}

@Composable
private fun PinSetupDialog(
    isChanging: Boolean,
    onDismiss: () -> Unit,
    onSaveNewPin: suspend (CharArray) -> Boolean,
    onSaved: () -> Unit,
    onError: (String) -> Unit
) {
    val colors = LocalZeroTrustColors.current
    val scope = rememberCoroutineScope()
    var newPin by remember { mutableStateOf("") }
    var confirmPin by remember { mutableStateOf("") }
    var localError by remember { mutableStateOf<String?>(null) }
    var isSaving by remember { mutableStateOf(false) }

    DisposableEffect(Unit) {
        onDispose {
            newPin = ""
            confirmPin = ""
        }
    }

    AlertDialog(
        onDismissRequest = { if (!isSaving) onDismiss() },
        containerColor = colors.surface,
        title = {
            HardenSensitiveWindow()
            Text(if (isChanging) "设置新数字 PIN" else "创建数字 PIN 码")
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedTextField(
                    value = newPin,
                    onValueChange = { raw ->
                        newPin = raw.filter { it.isDigit() }
                        localError = null
                    },
                    label = { Text("输入新 PIN（至少 4 位数字）") },
                    enabled = !isSaving,
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword, autoCorrectEnabled = false),
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = confirmPin,
                    onValueChange = { raw ->
                        confirmPin = raw.filter { it.isDigit() }
                        localError = null
                    },
                    label = { Text("再次确认新 PIN") },
                    enabled = !isSaving,
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword, autoCorrectEnabled = false),
                    modifier = Modifier.fillMaxWidth()
                )
                if (!localError.isNullOrBlank()) {
                    Text(
                        text = localError!!,
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.danger
                    )
                }
            }
        },
        confirmButton = {
            Button(
                enabled = !isSaving,
                onClick = {
                    when {
                        newPin.length < 4 -> localError = "PIN 长度至少需要 4 位数字"
                        newPin != confirmPin -> localError = "两次输入的 PIN 码不一致"
                        else -> {
                            isSaving = true
                            val chars = newPin.toCharArray()
                            newPin = ""
                            confirmPin = ""
                            scope.launch {
                                val ok = try {
                                    withContext(Dispatchers.Default) { onSaveNewPin(chars) }
                                } finally {
                                    Arrays.fill(chars, '\u0000')
                                }
                                isSaving = false
                                if (ok) {
                                    onSaved()
                                } else {
                                    onError("保存 PIN 码失败")
                                }
                            }
                        }
                    }
                }
            ) {
                Text(if (isSaving) "保存中..." else "确认保存")
            }
        },
        dismissButton = {
            TextButton(enabled = !isSaving, onClick = onDismiss) {
                Text("取消")
            }
        }
    )
}
