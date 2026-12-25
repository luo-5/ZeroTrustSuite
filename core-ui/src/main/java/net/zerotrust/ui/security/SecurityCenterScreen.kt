package net.zerotrust.ui.security

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.zerotrust.crypto.AuthBoundKeyManager
import net.zerotrust.crypto.HardwareKeyStoreManager
import net.zerotrust.crypto.LockTimeoutOption
import net.zerotrust.crypto.PinAttemptLimiter
import net.zerotrust.crypto.SyncKeyStore
import net.zerotrust.ui.components.HardenSensitiveWindow
import net.zerotrust.ui.theme.LocalZeroTrustColors
import net.zerotrust.ui.theme.ZeroTrustThemeMode
import java.util.Arrays
import javax.crypto.Cipher

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SecurityCenterScreen(
    activity: FragmentActivity,
    themeMode: ZeroTrustThemeMode,
    startupLockEnabled: Boolean,
    lockTimeoutOption: LockTimeoutOption,
    strongBiometricEnabled: Boolean,
    hasPinConfigured: Boolean,
    keyStoreManager: HardwareKeyStoreManager? = null,
    syncKeyStore: SyncKeyStore? = null,
    authBoundKeyManager: AuthBoundKeyManager? = null,
    authBoundSecretAad: ByteArray? = null,
    provideAuthBoundPlainSecret: (() -> ByteArray)? = null,
    pinAttemptLimiter: PinAttemptLimiter? = null,
    onThemeModeChange: (ZeroTrustThemeMode) -> Unit,
    onStartupLockChange: (Boolean) -> Unit,
    onLockTimeoutChange: (LockTimeoutOption) -> Unit,
    onStrongBiometricEnabled: (wrappedFrame: ByteArray, pinForBackup: CharArray?) -> Unit,
    onStrongBiometricDisabled: () -> Unit,
    onLockNow: () -> Unit,
    onVerifyPin: suspend (CharArray) -> Boolean,
    onSaveNewPin: suspend (CharArray) -> Boolean,
    onClearPin: (suspend () -> Boolean)? = null,
    onBack: () -> Unit
) {
    val context = LocalContext.current
    val colors = LocalZeroTrustColors.current
    val scope = rememberCoroutineScope()

    HardenSensitiveWindow()

    val canUseStrongBio = remember(context) { BiometricReAuthGate.canUseStrongBiometricOnly(context) }
    var statusMessage by remember { mutableStateOf<String?>(null) }
    var isStatusError by remember { mutableStateOf(false) }

    var pendingAction by remember { mutableStateOf<ReAuthAction?>(null) }
    var pendingPinSuccess by remember { mutableStateOf<(() -> Unit)?>(null) }
    var pendingStrongPinVerify by remember { mutableStateOf(false) }
    var pinBusy by remember { mutableStateOf(false) }
    var pinError by remember { mutableStateOf<String?>(null) }

    fun setFeedback(message: String, isError: Boolean) {
        statusMessage = message
        isStatusError = isError
    }

    fun startCryptoBioEnrollment(verifiedPinCopy: CharArray?) {
        val mgr = authBoundKeyManager ?: run {
            verifiedPinCopy?.let { Arrays.fill(it, '\u0000') }
            return
        }
        val secretProvider = provideAuthBoundPlainSecret ?: run {
            verifiedPinCopy?.let { Arrays.fill(it, '\u0000') }
            return
        }
        val aad = authBoundSecretAad
        if (aad == null || aad.isEmpty()) {
            verifiedPinCopy?.let { Arrays.fill(it, '\u0000') }
            setFeedback("强生物识别硬件密钥缺少有效 purposeAad", true)
            return
        }
        try {
            val crypto = mgr.createEncryptCryptoObject()
            BiometricReAuthGate.promptCryptoBiometric(
                activity = activity,
                action = ReAuthAction.TOGGLE_STRONG_BIOMETRIC,
                cryptoObject = crypto,
                onSuccess = { verified ->
                    val cipher: Cipher? = verified?.cipher
                    if (cipher == null) {
                        verifiedPinCopy?.let { Arrays.fill(it, '\u0000') }
                        setFeedback("强生物识别认证句柄无效", true)
                        return@promptCryptoBiometric
                    }
                    scope.launch {
                        try {
                            val wrapped = withContext(Dispatchers.Default) {
                                val plain = secretProvider()
                                try {
                                    mgr.wrapSecret(cipher, plain, aad)
                                } finally {
                                    Arrays.fill(plain, 0.toByte())
                                }
                            }
                            onStrongBiometricEnabled(wrapped, verifiedPinCopy)
                            setFeedback("已启用强生物识别 CryptoObject 硬件绑定", false)
                        } catch (e: Exception) {
                            verifiedPinCopy?.let { Arrays.fill(it, '\u0000') }
                            setFeedback(e.message ?: "硬件密钥封装失败", true)
                        }
                    }
                },
                onError = { _, err ->
                    verifiedPinCopy?.let { Arrays.fill(it, '\u0000') }
                    setFeedback(err, true)
                },
                onCancel = {
                    verifiedPinCopy?.let { Arrays.fill(it, '\u0000') }
                }
            )
        } catch (e: Exception) {
            verifiedPinCopy?.let { Arrays.fill(it, '\u0000') }
            setFeedback(e.message ?: "无法创建硬件绑定密钥", true)
        }
    }

    DisposableEffect(Unit) {
        onDispose {
            pendingPinSuccess = null
        }
    }

    fun requireReAuth(action: ReAuthAction, onAuthenticated: () -> Unit) {
        BiometricReAuthGate.promptReAuth(
            activity = activity,
            action = action,
            onSuccess = onAuthenticated,
            onFallbackToPin = if (hasPinConfigured) {
                {
                    pendingAction = action
                    pendingPinSuccess = onAuthenticated
                    pinError = null
                }
            } else {
                null
            },
            onError = { err -> setFeedback(err, true) }
        )
    }

    BackHandler(onBack = onBack)

    Scaffold(
        containerColor = colors.background,
        topBar = {
            TopAppBar(
                title = { Text("安全与外观中心") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                            contentDescription = "返回"
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = colors.background,
                    titleContentColor = colors.textPrimary,
                    navigationIconContentColor = colors.textPrimary
                )
            )
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .imePadding()
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            if (!statusMessage.isNullOrBlank()) {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = if (isStatusError) colors.dangerContainer else colors.successContainer,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(12.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Icon(
                            imageVector = if (isStatusError) Icons.Rounded.ErrorOutline else Icons.Rounded.VerifiedUser,
                            contentDescription = null,
                            tint = if (isStatusError) colors.onDangerContainer else colors.onSuccessContainer,
                            modifier = Modifier.size(18.dp)
                        )
                        Text(
                            text = statusMessage!!,
                            style = MaterialTheme.typography.bodySmall,
                            color = if (isStatusError) colors.onDangerContainer else colors.onSuccessContainer
                        )
                    }
                }
            }

            ThemeModeSelectorCard(
                themeMode = themeMode,
                onThemeModeChange = onThemeModeChange
            )

            LockAndStrongBiometricCard(
                startupLockEnabled = startupLockEnabled,
                lockTimeoutOption = lockTimeoutOption,
                strongBiometricEnabled = strongBiometricEnabled,
                canUseStrongBio = canUseStrongBio,
                strongBioAvailableForConfig = authBoundKeyManager != null && provideAuthBoundPlainSecret != null,
                onToggleStartupLock = { wantEnable ->
                    if (wantEnable) {
                        if (!hasPinConfigured && !BiometricReAuthGate.canUseBiometricOrCredential(context)) {
                            setFeedback("请先设置数字 PIN 或开启系统生物识别/锁屏凭据", true)
                        } else {
                            onStartupLockChange(true)
                            setFeedback("已开启应用启动锁", false)
                        }
                    } else if (strongBiometricEnabled) {
                        setFeedback("已启用强生物识别硬件密钥绑定，禁止关闭启动锁；请先停用强生物识别模式", true)
                    } else {
                        requireReAuth(ReAuthAction.DISABLE_STARTUP_LOCK) {
                            onStartupLockChange(false)
                            setFeedback("已关闭应用启动锁", false)
                        }
                    }
                },
                onLockNow = onLockNow,
                onLockTimeoutChange = { newOption ->
                    if (newOption != lockTimeoutOption) {
                        if (startupLockEnabled && newOption.timeoutMs > lockTimeoutOption.timeoutMs) {
                            requireReAuth(ReAuthAction.WEAKEN_LOCK_TIMEOUT) {
                                onLockTimeoutChange(newOption)
                                setFeedback("已更新自动锁定超时为 ${newOption.label}", false)
                            }
                        } else {
                            onLockTimeoutChange(newOption)
                            setFeedback("已更新自动锁定超时为 ${newOption.label}", false)
                        }
                    }
                },
                onToggleStrongBiometric = { enable ->
                    if (!enable) {
                        requireReAuth(ReAuthAction.TOGGLE_STRONG_BIOMETRIC) {
                            authBoundKeyManager?.deleteBoundKey()
                            onStrongBiometricDisabled()
                            setFeedback("已关闭强生物识别硬件密钥绑定", false)
                        }
                    } else if (authBoundKeyManager != null && provideAuthBoundPlainSecret != null) {
                        if (hasPinConfigured) {
                            pinError = null
                            pendingStrongPinVerify = true
                        } else {
                            startCryptoBioEnrollment(null)
                        }
                    }
                }
            )

            PinManagementSection(
                activity = activity,
                hasPinConfigured = hasPinConfigured,
                pinAttemptLimiter = pinAttemptLimiter,
                onVerifyPin = onVerifyPin,
                onSaveNewPin = onSaveNewPin,
                onClearPin = onClearPin,
                onRequireReAuth = { action, cb -> requireReAuth(action, cb) },
                onFeedback = ::setFeedback
            )

            SecurityAuditCard(
                keyStoreManager = keyStoreManager,
                syncKeyStore = syncKeyStore
            )
        }
    }

    val activeAction = pendingAction
    if (activeAction != null) {
        PassphraseInputSheet(
            title = activeAction.promptTitle,
            subtitle = "请输入安全 PIN 码完成验证",
            mode = SecretInputMode.NUMERIC_PIN,
            minLength = 4,
            confirmLabel = "验证继续",
            isBusy = pinBusy,
            errorMessage = pinError,
            pinAttemptLimiter = pinAttemptLimiter,
            onDismiss = {
                pendingAction = null
                pendingPinSuccess = null
                pinError = null
            },
            onSubmit = { pinChars ->
                pinBusy = true
                pinError = null
                scope.launch {
                    val ok = try {
                        withContext(Dispatchers.Default) { onVerifyPin(pinChars) }
                    } finally {
                        Arrays.fill(pinChars, '\u0000')
                    }
                    pinBusy = false
                    if (ok) {
                        val cb = pendingPinSuccess
                        pendingAction = null
                        pendingPinSuccess = null
                        cb?.invoke()
                    } else {
                        val st = pinAttemptLimiter?.checkLockoutState()
                        pinError = if (st != null && st.isLockedOut) "尝试次数过多，已进入防暴力破解冷却" else "PIN 码校验失败"
                    }
                }
            }
        )
    }

    if (pendingStrongPinVerify) {
        PassphraseInputSheet(
            title = "验证 PIN 以同步绑定应急恢复护盾",
            subtitle = "开启强生物识别时将同步以当前 PIN 封装金库密钥备份，防止指纹变更导致锁死",
            mode = SecretInputMode.NUMERIC_PIN,
            minLength = 4,
            confirmLabel = "验证并继续指纹认证",
            isBusy = pinBusy,
            errorMessage = pinError,
            pinAttemptLimiter = pinAttemptLimiter,
            onDismiss = {
                pendingStrongPinVerify = false
                pinError = null
            },
            onSubmit = { pinChars ->
                pinBusy = true
                pinError = null
                val backupCopy = pinChars.clone()
                scope.launch {
                    val ok = try {
                        withContext(Dispatchers.Default) { onVerifyPin(pinChars) }
                    } finally {
                        Arrays.fill(pinChars, '\u0000')
                    }
                    pinBusy = false
                    if (ok) {
                        pendingStrongPinVerify = false
                        startCryptoBioEnrollment(backupCopy)
                    } else {
                        Arrays.fill(backupCopy, '\u0000')
                        val st = pinAttemptLimiter?.checkLockoutState()
                        pinError = if (st != null && st.isLockedOut) "尝试次数过多，已进入防暴力破解冷却" else "PIN 码校验失败"
                    }
                }
            }
        )
    }
}
