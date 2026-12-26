package net.zerotrust.ui.lock

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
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
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.zerotrust.crypto.AuthBoundKeyManager
import net.zerotrust.crypto.BiometricCryptoHelper
import net.zerotrust.crypto.NfcShamirCodec
import net.zerotrust.crypto.PinAttemptLimiter
import net.zerotrust.ui.components.HardenSensitiveWindow
import net.zerotrust.ui.security.BiometricReAuthGate
import net.zerotrust.ui.security.ReAuthAction
import net.zerotrust.ui.security.checkLockoutState
import net.zerotrust.ui.theme.LocalZeroTrustColors
import java.util.Arrays

@Composable
fun ZeroTrustLockScreen(
    activity: FragmentActivity,
    appTitle: String,
    appSubtitle: String = "零信任安全保护已激活",
    hasPinConfigured: Boolean,
    pinAttemptLimiter: PinAttemptLimiter? = null,
    strongBiometricEnabled: Boolean = false,
    biometricKeyInvalidated: Boolean = false,
    authBoundKeyManager: AuthBoundKeyManager? = null,
    wrappedSecretFrame: ByteArray? = null,
    wrappedSecretAad: ByteArray? = null,
    autoPromptBiometricOnLaunch: Boolean = true,
    nfcAppScope: NfcShamirCodec.AppScope? = null,
    onVerifyPin: suspend (CharArray) -> Boolean,
    onUnlocked: () -> Unit,
    onStrongBiometricUnwrapped: ((ByteArray) -> Unit)? = null,
    onBiometricKeyInvalidated: (() -> Unit)? = null,
    onOpenRecoveryCenter: (() -> Unit)? = null,
    onVerifyPinForRecovery: (suspend (CharArray) -> RecoveryPinOutcome)? = null,
    onRecoverFromZtbak: (suspend (String, CharArray) -> Result<String>)? = null,
    onRecoverFromCloudWithKey: (suspend (CharArray) -> Result<String>)? = null
) {
    val context = LocalContext.current
    val colors = LocalZeroTrustColors.current
    val scope = rememberCoroutineScope()

    HardenSensitiveWindow()

    val canUseStandardBio = remember(context) { BiometricCryptoHelper.isBiometricAvailable(context) }
    val canUseStrongCryptoBio = remember(
        context,
        strongBiometricEnabled,
        authBoundKeyManager,
        wrappedSecretFrame
    ) {
        strongBiometricEnabled &&
            authBoundKeyManager != null &&
            wrappedSecretFrame != null &&
            wrappedSecretFrame.isNotEmpty() &&
            BiometricReAuthGate.canUseStrongBiometricOnly(context)
    }

    var pinInput by remember { mutableStateOf("") }
    var isVerifying by remember { mutableStateOf(false) }
    var errorMessage by remember { mutableStateOf<String?>(null) }
    var keyInvalidatedMessage by remember { mutableStateOf<String?>(null) }
    var showRecoveryPinVerify by remember { mutableStateOf(false) }
    var recoveryPinBusy by remember { mutableStateOf(false) }
    var recoveryPinError by remember { mutableStateOf<String?>(null) }
    var showLockedRecoverySheet by remember { mutableStateOf(false) }

    var remainingLockoutMs by remember {
        mutableLongStateOf(pinAttemptLimiter?.checkLockoutState()?.remainingLockoutMs ?: 0L)
    }
    var failedAttempts by remember {
        mutableIntStateOf(pinAttemptLimiter?.checkLockoutState()?.failedAttempts ?: 0)
    }

    LaunchedEffect(pinAttemptLimiter, remainingLockoutMs) {
        if (pinAttemptLimiter != null && remainingLockoutMs > 0L) {
            while (remainingLockoutMs > 0L) {
                delay(250L)
                val status = pinAttemptLimiter.checkLockoutState()
                remainingLockoutMs = status.remainingLockoutMs
                failedAttempts = status.failedAttempts
            }
        }
    }

    DisposableEffect(Unit) {
        onDispose { pinInput = "" }
    }

    fun triggerBiometricUnlock() {
        if (isVerifying) return
        errorMessage = null

        if (canUseStrongCryptoBio && authBoundKeyManager != null && wrappedSecretFrame != null) {
            launchStrongCryptoBiometricUnlock(
                activity = activity,
                scope = scope,
                authBoundKeyManager = authBoundKeyManager,
                wrappedSecretFrame = wrappedSecretFrame,
                wrappedSecretAad = wrappedSecretAad,
                hasPinConfigured = hasPinConfigured,
                onBusyChange = { isVerifying = it },
                onSuccess = { plain ->
                    pinAttemptLimiter?.recordSuccess()
                    onStrongBiometricUnwrapped?.invoke(plain)
                    onUnlocked()
                },
                onKeyInvalidated = { msg ->
                    keyInvalidatedMessage = msg
                    onBiometricKeyInvalidated?.invoke()
                },
                onError = { err -> errorMessage = err }
            )
            return
        } else if (!strongBiometricEnabled && canUseStandardBio) {
            BiometricCryptoHelper.promptBiometric(
                activity = activity,
                title = "解锁 $appTitle",
                subtitle = "请验证指纹、面容或设备锁屏凭据",
                onSuccess = {
                    pinAttemptLimiter?.recordSuccess()
                    onUnlocked()
                },
                onError = { err -> errorMessage = err }
            )
        } else if (strongBiometricEnabled) {
            errorMessage = "强生物识别硬件当前不可用，请使用已绑定的数字 PIN 码或下方恢复入口"
        }
    }

    fun submitPin() {
        if (isVerifying || !hasPinConfigured) return
        val currentStatus = pinAttemptLimiter?.checkLockoutState()
        if (currentStatus != null && currentStatus.isLockedOut) {
            remainingLockoutMs = currentStatus.remainingLockoutMs
            failedAttempts = currentStatus.failedAttempts
            return
        }
        if (pinInput.isEmpty()) {
            errorMessage = "请输入数字 PIN 码"
            return
        }
        val chars = pinInput.toCharArray()
        pinInput = ""
        isVerifying = true
        errorMessage = null

        scope.launch {
            val verified = try {
                withContext(Dispatchers.Default) { onVerifyPin(chars) }
            } finally {
                Arrays.fill(chars, '\u0000')
            }
            isVerifying = false
            if (verified) {
                pinAttemptLimiter?.recordSuccess()
                failedAttempts = 0
                remainingLockoutMs = 0L
                onUnlocked()
            } else {
                val status = pinAttemptLimiter?.checkLockoutState()
                if (status != null) {
                    failedAttempts = status.failedAttempts
                    remainingLockoutMs = status.remainingLockoutMs
                    errorMessage = if (status.isLockedOut) {
                        "连续输错 ${status.failedAttempts} 次，已进入防暴力破解冷却"
                    } else if (strongBiometricEnabled) {
                        "PIN 码错误或尚未绑定强生物识别应急密钥备份（已失败 ${status.failedAttempts} 次）"
                    } else {
                        "PIN 码错误（已失败 ${status.failedAttempts} 次）"
                    }
                } else {
                    errorMessage = "PIN 码错误"
                }
            }
        }
    }

    LaunchedEffect(autoPromptBiometricOnLaunch) {
        if (autoPromptBiometricOnLaunch && (canUseStrongCryptoBio || (!strongBiometricEnabled && canUseStandardBio))) {
            triggerBiometricUnlock()
        }
    }

    Surface(
        modifier = Modifier.fillMaxSize(),
        color = colors.background
    ) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .imePadding()
                .padding(horizontal = 24.dp, vertical = 32.dp),
            contentAlignment = Alignment.Center
        ) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(24.dp),
                color = colors.surfaceContainerLow,
                tonalElevation = 2.dp
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(24.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(14.dp)
                ) {
                    LockScreenHeader(
                        appTitle = appTitle,
                        appSubtitle = appSubtitle,
                        strongBiometricEnabled = strongBiometricEnabled
                    )

                    val showInvalidBanner = !keyInvalidatedMessage.isNullOrBlank() ||
                        biometricKeyInvalidated ||
                        (strongBiometricEnabled && !canUseStrongCryptoBio) ||
                        (!strongBiometricEnabled && !canUseStandardBio && !hasPinConfigured)
                    val hasRestrictedRecovery = onRecoverFromZtbak != null || onRecoverFromCloudWithKey != null
                    if (showInvalidBanner) {
                        val bannerMsg = keyInvalidatedMessage
                            ?: if (!strongBiometricEnabled) {
                                "设备锁屏凭据不可用，请先在系统设置中重新启用，再返回应用验证身份。"
                            } else if (hasPinConfigured) {
                                "强生物识别密钥暂不可用或已失效，您可直接使用已绑定的数字 PIN 码解锁，或通过受限恢复中心重建金库。"
                            } else {
                                "强生物识别硬件密钥已失效，请通过已知同步密钥、NFC Shamir 分片或 .ztbak 加密备份恢复。"
                            }
                        KeyInvalidatedBanner(
                            message = bannerMsg,
                            onOpenRecoveryCenter = if (hasRestrictedRecovery || onOpenRecoveryCenter != null) {
                                {
                                    when (LockRecoveryGate.decideRecoveryEntry(hasPinConfigured, showInvalidBanner)) {
                                        LockRecoveryGate.RecoveryEntryDecision.REQUIRE_PIN_FIRST -> {
                                            recoveryPinError = null
                                            showRecoveryPinVerify = true
                                        }
                                        LockRecoveryGate.RecoveryEntryDecision.OPEN_RESTRICTED_LOCKED_RECOVERY -> {
                                            BiometricReAuthGate.promptReAuth(
                                                activity, ReAuthAction.RESTORE_VAULT,
                                                onSuccess = {
                                                    if (hasRestrictedRecovery) showLockedRecoverySheet = true
                                                    else onOpenRecoveryCenter?.invoke()
                                                },
                                                onError = { errorMessage = it }
                                            )
                                        }
                                    }
                                }
                            } else {
                                null
                            }
                        )
                    }

                    if (remainingLockoutMs > 0L) {
                        LockoutCooldownBanner(
                            failedAttempts = failedAttempts,
                            remainingLockoutMs = remainingLockoutMs
                        )
                    }

                    if (hasPinConfigured) {
                        LockPinEntrySection(
                            pinInput = pinInput,
                            isVerifying = isVerifying,
                            remainingLockoutMs = remainingLockoutMs,
                            onPinChange = { raw ->
                                pinInput = raw.filter { it.isDigit() }
                                errorMessage = null
                            },
                            onSubmit = { submitPin() }
                        )
                    }

                    if (canUseStrongCryptoBio || (!strongBiometricEnabled && canUseStandardBio)) {
                        FilledTonalButton(
                            onClick = { triggerBiometricUnlock() },
                            enabled = !isVerifying,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Icon(
                                imageVector = Icons.Rounded.Fingerprint,
                                contentDescription = null,
                                modifier = Modifier.size(18.dp)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                if (strongBiometricEnabled) {
                                    "使用强生物识别硬件解锁"
                                } else {
                                    "使用生物识别解锁"
                                }
                            )
                        }
                    }

                    if (!errorMessage.isNullOrBlank()) {
                        Text(
                            text = errorMessage!!,
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.danger,
                            textAlign = TextAlign.Center
                        )
                    }
                }
            }
        }
    }

    if (showRecoveryPinVerify) {
        val verifyHandler: suspend (CharArray) -> RecoveryPinOutcome = onVerifyPinForRecovery
            ?: { chars ->
                if (onVerifyPin(chars)) RecoveryPinOutcome.UNLOCKED_DIRECTLY else RecoveryPinOutcome.INVALID_PIN
            }
        RecoveryPinVerifySheet(
            scope = scope,
            pinAttemptLimiter = pinAttemptLimiter,
            isBusy = recoveryPinBusy,
            errorMessage = recoveryPinError,
            onBusyChange = { recoveryPinBusy = it },
            onErrorChange = { recoveryPinError = it },
            onVerifyPinForRecovery = verifyHandler,
            onUnlockedDirectly = {
                showRecoveryPinVerify = false
                onUnlocked()
                onOpenRecoveryCenter?.invoke()
            },
            onOpenRestrictedRecovery = {
                showRecoveryPinVerify = false
                // This branch is reached only after a successful, rate-limited app PIN check.
                BiometricReAuthGate.promptReAuth(
                    activity, ReAuthAction.RESTORE_VAULT,
                    onSuccess = { showLockedRecoverySheet = true },
                    onFallbackToPin = { showLockedRecoverySheet = true },
                    onError = { errorMessage = it }
                )
            },
            onDismiss = {
                showRecoveryPinVerify = false
                recoveryPinError = null
            }
        )
    }

    if (showLockedRecoverySheet) {
        ZeroTrustLockedRecoverySheet(
            activity = activity,
            nfcAppScope = nfcAppScope,
            onRecoverFromZtbak = onRecoverFromZtbak,
            onRecoverFromCloudWithKey = onRecoverFromCloudWithKey,
            onRecovered = { showLockedRecoverySheet = false },
            onDismiss = { showLockedRecoverySheet = false }
        )
    }
}
