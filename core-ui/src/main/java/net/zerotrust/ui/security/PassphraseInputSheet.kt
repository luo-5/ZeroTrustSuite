package net.zerotrust.ui.security

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import net.zerotrust.crypto.PinAttemptLimiter
import net.zerotrust.ui.components.HardenSensitiveWindow
import net.zerotrust.ui.components.VaultFormatters
import net.zerotrust.ui.theme.LocalZeroTrustColors
import java.util.Arrays

enum class SecretInputMode {
    NUMERIC_PIN,
    PASSPHRASE
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PassphraseInputSheet(
    title: String,
    subtitle: String,
    mode: SecretInputMode = SecretInputMode.NUMERIC_PIN,
    minLength: Int = 4,
    maxPinLength: Int = 12,
    confirmLabel: String = "确认",
    isBusy: Boolean = false,
    errorMessage: String? = null,
    pinAttemptLimiter: PinAttemptLimiter? = null,
    onDismiss: () -> Unit,
    onSubmit: (CharArray) -> Unit
) {
    val colors = LocalZeroTrustColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val safeMaxPin = maxPinLength.coerceIn(minLength.coerceAtLeast(4), 16)
    val pinBuffer = remember(safeMaxPin) { CharArray(safeMaxPin) }
    var pinLength by remember { mutableIntStateOf(0) }
    var passphraseText by remember { mutableStateOf("") }
    var showPassphrase by remember { mutableStateOf(false) }

    var remainingLockoutMs by remember(pinAttemptLimiter) {
        mutableLongStateOf(
            if (mode == SecretInputMode.NUMERIC_PIN) {
                pinAttemptLimiter?.checkLockoutState()?.remainingLockoutMs ?: 0L
            } else {
                0L
            }
        )
    }
    var failedAttempts by remember(pinAttemptLimiter) {
        mutableIntStateOf(
            if (mode == SecretInputMode.NUMERIC_PIN) {
                pinAttemptLimiter?.checkLockoutState()?.failedAttempts ?: 0
            } else {
                0
            }
        )
    }

    LaunchedEffect(pinAttemptLimiter, isBusy, errorMessage, mode) {
        if (mode == SecretInputMode.NUMERIC_PIN && pinAttemptLimiter != null) {
            val status = pinAttemptLimiter.checkLockoutState()
            remainingLockoutMs = status.remainingLockoutMs
            failedAttempts = status.failedAttempts
        }
    }

    LaunchedEffect(pinAttemptLimiter, remainingLockoutMs, mode) {
        if (mode == SecretInputMode.NUMERIC_PIN && pinAttemptLimiter != null && remainingLockoutMs > 0L) {
            while (remainingLockoutMs > 0L) {
                delay(250L)
                val status = pinAttemptLimiter.checkLockoutState()
                remainingLockoutMs = status.remainingLockoutMs
                failedAttempts = status.failedAttempts
            }
        }
    }

    val isLockedOut = mode == SecretInputMode.NUMERIC_PIN && remainingLockoutMs > 0L

    fun wipeInternalState() {
        Arrays.fill(pinBuffer, '\u0000')
        pinLength = 0
        passphraseText = ""
    }

    DisposableEffect(Unit) {
        onDispose { wipeInternalState() }
    }

    fun submitCurrentSecret() {
        if (isBusy || isLockedOut) return
        if (mode == SecretInputMode.NUMERIC_PIN) {
            if (pinLength < minLength) return
            val copy = pinBuffer.copyOfRange(0, pinLength)
            Arrays.fill(pinBuffer, '\u0000')
            pinLength = 0
            onSubmit(copy)
        } else {
            if (passphraseText.length < minLength) return
            val chars = passphraseText.toCharArray()
            passphraseText = ""
            onSubmit(chars)
        }
    }

    ModalBottomSheet(
        onDismissRequest = {
            if (!isBusy) {
                wipeInternalState()
                onDismiss()
            }
        },
        sheetState = sheetState,
        containerColor = colors.surface
    ) {
        HardenSensitiveWindow()
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .imePadding()
                .padding(horizontal = 20.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = colors.primaryContainer,
                    modifier = Modifier.size(44.dp)
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(
                            imageVector = if (mode == SecretInputMode.NUMERIC_PIN) {
                                Icons.Rounded.Lock
                            } else {
                                Icons.Rounded.Key
                            },
                            contentDescription = null,
                            tint = colors.onPrimaryContainer
                        )
                    }
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = title,
                        style = MaterialTheme.typography.titleLarge,
                        color = colors.textPrimary
                    )
                    Text(
                        text = subtitle,
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.textSecondary
                    )
                }
            }

            if (mode == SecretInputMode.NUMERIC_PIN) {
                if (isLockedOut) {
                    val remainSec = ((remainingLockoutMs + 999L) / 1000L).coerceAtLeast(1L)
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = colors.warningContainer,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = "PIN 尝试保护冷却中（失败 $failedAttempts 次），请等待 ${VaultFormatters.formatLockoutCountdown(remainingLockoutMs)}（约 ${remainSec} 秒）后重试",
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.onWarningContainer,
                            modifier = Modifier.padding(12.dp)
                        )
                    }
                }
                NumericPinPadBody(
                    pinLength = pinLength,
                    minLength = minLength,
                    maxLength = safeMaxPin,
                    isBusy = isBusy || isLockedOut,
                    onDigitClick = { digit ->
                        if (!isLockedOut && pinLength < safeMaxPin) {
                            pinBuffer[pinLength] = digit
                            pinLength += 1
                        }
                    },
                    onBackspace = {
                        if (pinLength > 0) {
                            pinLength -= 1
                            pinBuffer[pinLength] = '\u0000'
                        }
                    },
                    onClearAll = {
                        Arrays.fill(pinBuffer, '\u0000')
                        pinLength = 0
                    }
                )
            } else {
                OutlinedTextField(
                    value = passphraseText,
                    onValueChange = { passphraseText = it },
                    label = { Text("输入独立口令（至少 $minLength 位）") },
                    enabled = !isBusy,
                    singleLine = true,
                    visualTransformation = if (showPassphrase) {
                        VisualTransformation.None
                    } else {
                        PasswordVisualTransformation()
                    },
                    trailingIcon = {
                        IconButton(onClick = { showPassphrase = !showPassphrase }) {
                            Icon(
                                imageVector = if (showPassphrase) {
                                    Icons.Rounded.VisibilityOff
                                } else {
                                    Icons.Rounded.Visibility
                                },
                                contentDescription = if (showPassphrase) "隐藏口令" else "显示口令"
                            )
                        }
                    },
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        autoCorrectEnabled = false,
                        imeAction = ImeAction.Done
                    ),
                    keyboardActions = KeyboardActions(onDone = { submitCurrentSecret() }),
                    modifier = Modifier.fillMaxWidth()
                )
            }

            if (!errorMessage.isNullOrBlank()) {
                Text(
                    text = errorMessage,
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.danger
                )
            }

            val canSubmit = if (mode == SecretInputMode.NUMERIC_PIN) {
                !isLockedOut && pinLength >= minLength
            } else {
                passphraseText.length >= minLength
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedButton(
                    onClick = {
                        wipeInternalState()
                        onDismiss()
                    },
                    enabled = !isBusy,
                    modifier = Modifier.weight(1f)
                ) {
                    Text("取消")
                }
                Button(
                    onClick = { submitCurrentSecret() },
                    enabled = !isBusy && canSubmit,
                    modifier = Modifier.weight(1f)
                ) {
                    if (isBusy) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(16.dp),
                            strokeWidth = 2.dp,
                            color = colors.onPrimary
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text("校验中")
                    } else {
                        Text(confirmLabel)
                    }
                }
            }
            Spacer(modifier = Modifier.height(8.dp))
        }
    }
}
