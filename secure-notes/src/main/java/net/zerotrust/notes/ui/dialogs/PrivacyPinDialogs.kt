package net.zerotrust.notes.ui.dialogs

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.zerotrust.notes.NotesVaultRepository
import net.zerotrust.notes.currentKeepPalette
import net.zerotrust.ui.components.HardenSensitiveWindow
import net.zerotrust.ui.components.VaultFormatters
import java.util.Arrays

/**
 * 私密便签数字 PIN 核验弹窗：
 * - 仅允许数字键盘输入；
 * - CharArray 用后物理抹零；
 * - 接入 PinAttemptLimiter 退避冷却倒计时。
 */
@Composable
fun PrivacyPinVerificationDialog(
    repo: NotesVaultRepository,
    onDismiss: () -> Unit,
    onVerified: () -> Unit
) {
    val palette = currentKeepPalette()
    val coroutineScope = rememberCoroutineScope()
    val limiter = repo.preferences.pinAttemptLimiter

    var pinInput by remember { mutableStateOf("") }
    var errorMsg by remember { mutableStateOf("") }
    var isVerifying by remember { mutableStateOf(false) }
    var remainingLockoutMs by remember { mutableLongStateOf(limiter.getRemainingLockoutMs()) }
    var failedAttempts by remember { mutableIntStateOf(limiter.getFailedAttempts()) }

    LaunchedEffect(remainingLockoutMs) {
        while (remainingLockoutMs > 0L) {
            delay(250L)
            val status = limiter.getStatus()
            remainingLockoutMs = status.remainingLockoutMs
            failedAttempts = status.failedAttempts
        }
    }

    DisposableEffect(Unit) {
        onDispose { pinInput = "" }
    }

    fun submitVerification() {
        if (isVerifying) return
        val status = limiter.getStatus()
        if (status.isLockedOut) {
            remainingLockoutMs = status.remainingLockoutMs
            failedAttempts = status.failedAttempts
            errorMsg = "尝试次数过多，请等待冷却结束 (${VaultFormatters.formatLockoutCountdown(status.remainingLockoutMs)})"
            return
        }
        if (pinInput.length < 4) {
            errorMsg = "请输入至少 4 位数字 PIN 码"
            return
        }
        isVerifying = true
        errorMsg = ""
        val pinChars = pinInput.toCharArray()
        pinInput = ""

        coroutineScope.launch {
            val ok = try {
                withContext(Dispatchers.Default) { repo.verifyPrivacyPin(pinChars) }
            } finally {
                Arrays.fill(pinChars, '\u0000')
            }
            isVerifying = false
            if (ok) {
                limiter.recordSuccess()
                onVerified()
            } else {
                val nextStatus = limiter.recordFailure()
                failedAttempts = nextStatus.failedAttempts
                remainingLockoutMs = nextStatus.remainingLockoutMs
                errorMsg = if (nextStatus.isLockedOut) {
                    "连续失败 ${nextStatus.failedAttempts} 次，已进入冷却 (${VaultFormatters.formatLockoutCountdown(nextStatus.remainingLockoutMs)})"
                } else {
                    "PIN 码不正确（已失败 ${nextStatus.failedAttempts} 次）"
                }
            }
        }
    }

    AlertDialog(
        onDismissRequest = { if (!isVerifying) onDismiss() },
        containerColor = palette.surface,
        title = {
            HardenSensitiveWindow()
            Text(
                text = "验证安全 PIN",
                fontSize = 18.sp,
                fontWeight = FontWeight.Medium,
                color = palette.textPrimary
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
                    text = "请输入数字安全 PIN 码以解锁私密记事",
                    fontSize = 13.5.sp,
                    color = palette.textSecondary
                )
                if (remainingLockoutMs > 0L) {
                    Text(
                        text = "防暴力破解冷却中（失败 $failedAttempts 次）：${VaultFormatters.formatLockoutCountdown(remainingLockoutMs)}",
                        style = MaterialTheme.typography.bodySmall,
                        color = palette.warning
                    )
                }
                OutlinedTextField(
                    value = pinInput,
                    onValueChange = { raw ->
                        pinInput = raw.filter { it.isDigit() }
                        errorMsg = ""
                    },
                    label = { Text("数字安全 PIN") },
                    enabled = !isVerifying && remainingLockoutMs <= 0L,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.NumberPassword,
                        autoCorrectEnabled = false,
                        imeAction = ImeAction.Done
                    ),
                    keyboardActions = KeyboardActions(onDone = { submitVerification() }),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                if (errorMsg.isNotEmpty()) {
                    Text(text = errorMsg, fontSize = 12.sp, color = palette.danger)
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { submitVerification() },
                enabled = !isVerifying && remainingLockoutMs <= 0L && pinInput.isNotEmpty()
            ) {
                Text(if (isVerifying) "校验中..." else "解锁")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !isVerifying) {
                Text("取消")
            }
        }
    )
}

/**
 * 首次设置数字安全 PIN 双重确认弹窗（仅允许数字输入 + CharArray 用后清零）
 */
@Composable
fun PrivacyPinSetupDialog(
    repo: NotesVaultRepository,
    onDismiss: () -> Unit,
    onSetupSuccess: () -> Unit
) {
    val palette = currentKeepPalette()
    val coroutineScope = rememberCoroutineScope()
    var pinInput by remember { mutableStateOf("") }
    var confirmPinInput by remember { mutableStateOf("") }
    var errorMsg by remember { mutableStateOf("") }
    var isSaving by remember { mutableStateOf(false) }

    DisposableEffect(Unit) {
        onDispose {
            pinInput = ""
            confirmPinInput = ""
        }
    }

    AlertDialog(
        onDismissRequest = { if (!isSaving) onDismiss() },
        containerColor = palette.surface,
        title = {
            HardenSensitiveWindow()
            Text(
                text = "设置私密安全 PIN 码",
                fontSize = 18.sp,
                fontWeight = FontWeight.Medium,
                color = palette.textPrimary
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
                    text = "首次开启私密便签锁或启动锁，请设置至少 4 位数字安全 PIN 并确认",
                    fontSize = 13.5.sp,
                    color = palette.textSecondary
                )
                OutlinedTextField(
                    value = pinInput,
                    onValueChange = { raw ->
                        pinInput = raw.filter { it.isDigit() }
                        errorMsg = ""
                    },
                    label = { Text("输入新 PIN (至少 4 位数字)") },
                    enabled = !isSaving,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.NumberPassword,
                        autoCorrectEnabled = false,
                        imeAction = ImeAction.Next
                    ),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = confirmPinInput,
                    onValueChange = { raw ->
                        confirmPinInput = raw.filter { it.isDigit() }
                        errorMsg = ""
                    },
                    label = { Text("再次输入确认 PIN") },
                    enabled = !isSaving,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.NumberPassword,
                        autoCorrectEnabled = false,
                        imeAction = ImeAction.Done
                    ),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                if (errorMsg.isNotEmpty()) {
                    Text(text = errorMsg, fontSize = 12.sp, color = palette.danger)
                }
            }
        },
        confirmButton = {
            Button(
                enabled = !isSaving,
                onClick = {
                    when {
                        pinInput.length < 4 -> errorMsg = "PIN 长度需至少 4 位数字"
                        pinInput != confirmPinInput -> errorMsg = "两次输入的 PIN 码不一致"
                        else -> {
                            isSaving = true
                            errorMsg = ""
                            val pinChars = pinInput.toCharArray()
                            pinInput = ""
                            confirmPinInput = ""
                            coroutineScope.launch {
                                val ok = try {
                                    withContext(Dispatchers.Default) { repo.setPrivacyPin(pinChars) }
                                } finally {
                                    Arrays.fill(pinChars, '\u0000')
                                }
                                isSaving = false
                                if (ok) onSetupSuccess() else errorMsg = "保存 PIN 异常"
                            }
                        }
                    }
                }
            ) {
                Text(if (isSaving) "保存中..." else "确定设置")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !isSaving) {
                Text("取消")
            }
        }
    )
}
