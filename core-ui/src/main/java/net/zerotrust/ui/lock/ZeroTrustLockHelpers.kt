package net.zerotrust.ui.lock

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Timer
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.zerotrust.crypto.AuthBoundKeyManager
import net.zerotrust.crypto.BiometricKeyInvalidatedException
import net.zerotrust.crypto.PinAttemptLimiter
import net.zerotrust.ui.components.VaultFormatters
import net.zerotrust.ui.security.BiometricReAuthGate
import net.zerotrust.ui.security.PassphraseInputSheet
import net.zerotrust.ui.security.ReAuthAction
import net.zerotrust.ui.security.SecretInputMode
import net.zerotrust.ui.theme.LocalZeroTrustColors
import net.zerotrust.ui.theme.MonospaceTabularStyle
import java.util.Arrays
import javax.crypto.Cipher

@Composable
internal fun KeyInvalidatedBanner(
    message: String,
    onOpenRecoveryCenter: (() -> Unit)?
) {
    val colors = LocalZeroTrustColors.current
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = colors.dangerContainer,
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Icon(
                imageVector = Icons.Rounded.Warning,
                contentDescription = null,
                tint = colors.onDangerContainer,
                modifier = Modifier.size(18.dp)
            )
            Text(
                text = "身份验证暂不可用",
                style = MaterialTheme.typography.titleSmall,
                color = colors.onDangerContainer
            )
            Text(
                text = message,
                style = MaterialTheme.typography.bodySmall,
                color = colors.onDangerContainer
            )
            if (onOpenRecoveryCenter != null) {
                OutlinedButton(
                    onClick = onOpenRecoveryCenter,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("通过 PIN / 同步密钥 / .ztbak 恢复")
                }
            }
        }
    }
}

@Composable
internal fun LockoutCooldownBanner(
    failedAttempts: Int,
    remainingLockoutMs: Long
) {
    val colors = LocalZeroTrustColors.current
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = colors.warningContainer,
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(4.dp)
        ) {
            Icon(
                imageVector = Icons.Rounded.Timer,
                contentDescription = null,
                tint = colors.onWarningContainer,
                modifier = Modifier.size(20.dp)
            )
            Text(
                text = "PIN 尝试保护冷却中（失败 $failedAttempts 次）",
                style = MaterialTheme.typography.labelLarge,
                color = colors.onWarningContainer
            )
            Text(
                text = VaultFormatters.formatLockoutCountdown(remainingLockoutMs),
                style = MonospaceTabularStyle.copy(
                    fontSize = MaterialTheme.typography.headlineSmall.fontSize
                ),
                color = colors.onWarningContainer
            )
        }
    }
}

internal fun launchStrongCryptoBiometricUnlock(
    activity: FragmentActivity,
    scope: CoroutineScope,
    authBoundKeyManager: AuthBoundKeyManager,
    wrappedSecretFrame: ByteArray,
    wrappedSecretAad: ByteArray?,
    hasPinConfigured: Boolean,
    onBusyChange: (Boolean) -> Unit,
    onSuccess: (ByteArray) -> Unit,
    onKeyInvalidated: (String) -> Unit,
    onError: (String) -> Unit
) {
    try {
        require(wrappedSecretAad != null && wrappedSecretAad.isNotEmpty()) {
            "强生物识别解封缺少有效 purposeAad"
        }
        val cryptoObject = authBoundKeyManager.createDecryptCryptoObject(wrappedSecretFrame)
        BiometricReAuthGate.promptCryptoBiometric(
            activity = activity,
            action = ReAuthAction.TOGGLE_STRONG_BIOMETRIC,
            cryptoObject = cryptoObject,
            negativeButtonText = if (hasPinConfigured) "改用 PIN" else "取消",
            onSuccess = { verifiedCrypto ->
                val cipher: Cipher? = verifiedCrypto?.cipher
                if (cipher == null) {
                    onError("硬件加密认证句柄为空，请重试")
                    return@promptCryptoBiometric
                }
                scope.launch {
                    onBusyChange(true)
                    try {
                        val plain = withContext(Dispatchers.Default) {
                            authBoundKeyManager.unwrapSecret(
                                cipher = cipher,
                                wrappedFrame = wrappedSecretFrame,
                                aad = wrappedSecretAad
                            )
                        }
                        try {
                            onSuccess(plain)
                        } finally {
                            Arrays.fill(plain, 0.toByte())
                        }
                    } catch (e: BiometricKeyInvalidatedException) {
                        onKeyInvalidated(
                            e.message
                                ?: "系统生物特征发生变更，强绑定硬件密钥已失效。请使用已备份的同步密钥或本地 .ztbak 备份恢复。"
                        )
                    } catch (e: Exception) {
                        onError(e.message ?: "强生物识别解封失败")
                    } finally {
                        onBusyChange(false)
                    }
                }
            },
            onError = { _, msg -> onError(msg) }
        )
    } catch (e: BiometricKeyInvalidatedException) {
        onKeyInvalidated(
            e.message
                ?: "检测到系统指纹或面容发生变更，硬件绑定密钥已永久失效，请通过同步密钥或本地 .ztbak 备份恢复。"
        )
    } catch (e: Exception) {
        onError(e.message ?: "初始化强生物识别硬件密钥失败")
    }
}

@Composable
internal fun LockScreenHeader(
    appTitle: String,
    appSubtitle: String,
    strongBiometricEnabled: Boolean
) {
    val colors = LocalZeroTrustColors.current
    Surface(
        shape = RoundedCornerShape(18.dp),
        color = colors.primaryContainer,
        modifier = Modifier.size(64.dp)
    ) {
        Box(contentAlignment = Alignment.Center) {
            Icon(
                imageVector = if (strongBiometricEnabled) Icons.Rounded.VerifiedUser else Icons.Rounded.Lock,
                contentDescription = null,
                tint = colors.onPrimaryContainer,
                modifier = Modifier.size(30.dp)
            )
        }
    }
    Text(
        text = appTitle,
        style = MaterialTheme.typography.headlineSmall,
        color = colors.textPrimary,
        textAlign = TextAlign.Center
    )
    Text(
        text = appSubtitle,
        style = MaterialTheme.typography.bodySmall,
        color = colors.textSecondary,
        textAlign = TextAlign.Center
    )
}

@Composable
internal fun LockPinEntrySection(
    pinInput: String,
    isVerifying: Boolean,
    remainingLockoutMs: Long,
    onPinChange: (String) -> Unit,
    onSubmit: () -> Unit
) {
    var pinVisible by remember { mutableStateOf(false) }
    val enabled = !isVerifying && remainingLockoutMs <= 0L

    OutlinedTextField(
        value = pinInput,
        onValueChange = onPinChange,
        label = { Text("隐私数字 PIN 码") },
        singleLine = true,
        enabled = enabled,
        visualTransformation = if (pinVisible) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(
            keyboardType = KeyboardType.NumberPassword,
            autoCorrectEnabled = false,
            imeAction = ImeAction.Done
        ),
        keyboardActions = KeyboardActions(onDone = { if (enabled && pinInput.isNotEmpty()) onSubmit() }),
        trailingIcon = {
            IconButton(onClick = { pinVisible = !pinVisible }) {
                Icon(
                    imageVector = if (pinVisible) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                    contentDescription = if (pinVisible) "隐藏 PIN 码" else "显示 PIN 码"
                )
            }
        },
        modifier = Modifier.fillMaxWidth()
    )

    Button(
        onClick = onSubmit,
        enabled = enabled && pinInput.isNotEmpty(),
        modifier = Modifier.fillMaxWidth()
    ) {
        if (isVerifying) {
            CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp)
        } else {
            Text("验证 PIN 码并解锁")
        }
    }
}

@Composable
internal fun RecoveryPinVerifySheet(
    scope: CoroutineScope,
    pinAttemptLimiter: PinAttemptLimiter?,
    isBusy: Boolean,
    errorMessage: String?,
    onBusyChange: (Boolean) -> Unit,
    onErrorChange: (String?) -> Unit,
    onVerifyPinForRecovery: suspend (CharArray) -> RecoveryPinOutcome,
    onUnlockedDirectly: () -> Unit,
    onOpenRestrictedRecovery: () -> Unit,
    onDismiss: () -> Unit
) {
    PassphraseInputSheet(
        title = "验证 PIN 以进入恢复流程",
        subtitle = "已设置安全 PIN 码，继续恢复前必须先完成 PIN 校验",
        mode = SecretInputMode.NUMERIC_PIN,
        minLength = 4,
        confirmLabel = "验证继续",
        isBusy = isBusy,
        errorMessage = errorMessage,
        pinAttemptLimiter = pinAttemptLimiter,
        onDismiss = onDismiss,
        onSubmit = { pinChars ->
            onBusyChange(true)
            onErrorChange(null)
            scope.launch {
                val outcome = try {
                    withContext(Dispatchers.Default) { onVerifyPinForRecovery(pinChars) }
                } finally {
                    Arrays.fill(pinChars, '\u0000')
                }
                onBusyChange(false)
                when (outcome) {
                    RecoveryPinOutcome.UNLOCKED_DIRECTLY -> onUnlockedDirectly()
                    RecoveryPinOutcome.OPEN_RESTRICTED_RECOVERY -> onOpenRestrictedRecovery()
                    RecoveryPinOutcome.INVALID_PIN -> {
                        val st = pinAttemptLimiter?.getStatus()
                        onErrorChange(
                            if (st != null && st.isLockedOut) "连续输错次数过多，已进入冷却保护"
                            else "PIN 码错误，请重试"
                        )
                    }
                }
            }
        }
    )
}
