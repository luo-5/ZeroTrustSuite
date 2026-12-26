package net.zerotrust.ui.nfc

import android.content.Intent
import android.provider.Settings
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import net.zerotrust.crypto.NfcShamirCodec
import net.zerotrust.crypto.NfcTagHelper
import net.zerotrust.crypto.PinAttemptLimiter
import net.zerotrust.crypto.SyncKeyStore
import net.zerotrust.ui.components.HardenSensitiveWindow
import net.zerotrust.ui.security.BiometricReAuthGate
import net.zerotrust.ui.security.ReAuthAction
import net.zerotrust.ui.theme.LocalZeroTrustColors
import java.util.Arrays

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun NfcColdBackupWizardScreen(
    activity: FragmentActivity,
    appScope: NfcShamirCodec.AppScope,
    syncKeyStore: SyncKeyStore,
    hasPinFallback: Boolean = false,
    pinAttemptLimiter: PinAttemptLimiter? = null,
    onVerifyFallbackPin: (suspend (CharArray) -> Boolean)? = null,
    onBack: () -> Unit,
    onSyncKeyRestored: () -> Unit,
    topHeaderContent: (@Composable () -> Unit)? = null
) {
    val context = LocalContext.current
    val colors = LocalZeroTrustColors.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val scope = rememberCoroutineScope()
    val state = rememberNfcWizardSessionState()

    HardenSensitiveWindow()

    var nfcSupported by remember { mutableStateOf(NfcTagHelper.isNfcSupported(context)) }
    var nfcEnabled by remember { mutableStateOf(NfcTagHelper.isNfcEnabled(context)) }

    DisposableEffect(lifecycleOwner, context) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                nfcSupported = NfcTagHelper.isNfcSupported(context)
                nfcEnabled = NfcTagHelper.isNfcEnabled(context)
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    var syncKeyByteLength by remember { mutableIntStateOf(32) }
    LaunchedEffect(syncKeyStore, state.currentStep, state.operation) {
        if (state.currentStep == NfcWizardStep.STEP_2_SECURITY &&
            state.operation == NfcWizardOperation.BACKUP_SHAMIR_KEY
        ) {
            syncKeyByteLength = withContext(Dispatchers.IO) {
                try {
                    val chars = syncKeyStore.getOrCreateKeyChars()
                    try {
                        net.zerotrust.crypto.SecureBytes.use(
                            net.zerotrust.crypto.CharUtils.charsToUtf8Bytes(chars)
                        ) { it.size }
                    } finally {
                        Arrays.fill(chars, '\u0000')
                    }
                } catch (_: SecurityException) {
                    32
                }
            }
        } else {
            syncKeyByteLength = 32
        }
    }

    fun requireNfcReAuth(action: ReAuthAction, onAuthenticated: () -> Unit) {
        BiometricReAuthGate.promptReAuth(
            activity = activity,
            action = action,
            onSuccess = onAuthenticated,
            onFallbackToPin = if (hasPinFallback && onVerifyFallbackPin != null) {
                {
                    state.pendingPinReAuthAction = action
                    state.pendingPinReAuthCallback = onAuthenticated
                    state.pinSheetError = null
                    state.showPinReAuthSheet = true
                }
            } else {
                null
            },
            onError = { err ->
                state.isStatusError = true
                state.statusText = err
            }
        )
    }
    val estimatedNdefBytes = remember(syncKeyByteLength, state.usePassphraseHardening) {
        NfcShamirCodec.estimateNdefBytes(syncKeyByteLength, state.usePassphraseHardening)
    }

    DisposableEffect(Unit) {
        onDispose {
            NfcTagHelper.disableReaderMode(activity)
            state.wipeAllTransientSecrets()
        }
    }

    val step2Validation = state.validateStep2()
    val isAwaitingTag = state.isAwaitingTag(nfcSupported, nfcEnabled)

    DisposableEffect(isAwaitingTag, activity) {
        if (isAwaitingTag) {
            NfcTagHelper.enableReaderMode(activity) { tag ->
                handleDiscoveredWizardTag(tag, state, scope, appScope)
            }
        } else {
            NfcTagHelper.disableReaderMode(activity)
        }
        onDispose { NfcTagHelper.disableReaderMode(activity) }
    }

    fun handleNavigatePrevious() {
        val prev = NfcWizardValidator.previousStep(state.currentStep, state.operation)
        if (prev != null) {
            if (state.currentStep == NfcWizardStep.STEP_3_TAP_PROGRESS) {
                state.encodedShares.forEach { it.wipe() }
                state.encodedShares = emptyList()
                state.currentShareWriteIdx = 0
            }
            state.currentStep = prev
        } else {
            state.wipeAllTransientSecrets()
            onBack()
        }
    }

    BackHandler(enabled = !state.isBusy, onBack = ::handleNavigatePrevious)

    Scaffold(
        containerColor = colors.background,
        topBar = {
            TopAppBar(
                title = { Text("NFC 冷备份与 Shamir 分片") },
                navigationIcon = {
                    IconButton(
                        enabled = !state.isBusy,
                        onClick = {
                            state.wipeAllTransientSecrets()
                            onBack()
                        }
                    ) {
                        Icon(imageVector = Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "返回")
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = colors.background,
                    titleContentColor = colors.textPrimary,
                    navigationIconContentColor = colors.textPrimary
                )
            )
        },
        bottomBar = {
            NfcWizardBottomBar(
                currentStep = state.currentStep,
                operation = state.operation,
                isBusy = state.isBusy,
                canProceedStep2 = step2Validation is NfcValidationResult.Valid && nfcSupported && nfcEnabled,
                onPrevious = ::handleNavigatePrevious,
                onNextFromStep1 = {
                    state.currentStep = if (state.operation == NfcWizardOperation.RESTORE_SHAMIR_KEY) {
                        NfcWizardStep.STEP_3_TAP_PROGRESS
                    } else {
                        NfcWizardStep.STEP_2_SECURITY
                    }
                    state.statusText = ""
                    state.isStatusError = false
                },
                onNextFromStep2 = {
                    val advanceCheck = NfcWizardValidator.canAdvanceToStep(
                        current = state.currentStep,
                        target = NfcWizardStep.STEP_3_TAP_PROGRESS,
                        operation = state.operation,
                        step2Validation = step2Validation,
                        nfcReady = nfcSupported && nfcEnabled
                    )
                    if (advanceCheck is NfcValidationResult.Invalid) {
                        state.isStatusError = true
                        state.statusText = advanceCheck.reason
                    } else if (state.operation == NfcWizardOperation.BACKUP_SHAMIR_KEY) {
                        requireNfcReAuth(ReAuthAction.VIEW_OR_COPY_SYNC_KEY) {
                            prepareAndEnterWizardStep3(
                                state = state,
                                step2Validation = step2Validation,
                                nfcReady = nfcSupported && nfcEnabled,
                                scope = scope,
                                syncKeyStore = syncKeyStore,
                                appScope = appScope
                            )
                        }
                    } else {
                        prepareAndEnterWizardStep3(
                            state = state,
                            step2Validation = step2Validation,
                            nfcReady = nfcSupported && nfcEnabled,
                            scope = scope,
                            syncKeyStore = syncKeyStore,
                            appScope = appScope
                        )
                    }
                },
                onFinish = {
                    state.wipeAllTransientSecrets()
                    onBack()
                }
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
            topHeaderContent?.invoke()
            NfcWizardStepIndicator(currentStep = state.currentStep)
            NfcHardwareBanner(
                nfcSupported = nfcSupported,
                nfcEnabled = nfcEnabled,
                onOpenNfcSettings = { context.startActivity(Intent(Settings.ACTION_NFC_SETTINGS)) },
                onRefreshStatus = {
                    nfcSupported = NfcTagHelper.isNfcSupported(context)
                    nfcEnabled = NfcTagHelper.isNfcEnabled(context)
                }
            )
            when (state.currentStep) {
                NfcWizardStep.STEP_1_PLAN -> NfcStep1PlanSection(
                    operation = state.operation,
                    selectedThreshold = state.selectedThreshold,
                    selectedTotalShares = state.selectedTotalShares,
                    onSelectOperation = {
                        state.operation = it
                        state.wipeAllTransientSecrets()
                    },
                    onSelectThresholdAndTotal = { k, n ->
                        state.selectedThreshold = k
                        state.selectedTotalShares = n
                    }
                )
                NfcWizardStep.STEP_2_SECURITY -> NfcStep2ParamsSection(
                    operation = state.operation,
                    selectedThreshold = state.selectedThreshold,
                    selectedTotalShares = state.selectedTotalShares,
                    estimatedNdefBytes = estimatedNdefBytes,
                    usePassphraseHardening = state.usePassphraseHardening,
                    passphrase = state.passphrase,
                    passphraseConfirm = state.passphraseConfirm,
                    enableReversibleWriteProtect = state.enableReversibleWriteProtect,
                    writeProtectPassword = state.writeProtectPassword,
                    writeProtectPasswordConfirm = state.writeProtectPasswordConfirm,
                    validationResult = step2Validation,
                    onTogglePassphraseHardening = { state.usePassphraseHardening = it },
                    onPassphraseChange = { state.passphrase = it },
                    onPassphraseConfirmChange = { state.passphraseConfirm = it },
                    onToggleReversibleWriteProtect = { state.enableReversibleWriteProtect = it },
                    onWriteProtectPasswordChange = { state.writeProtectPassword = it },
                    onWriteProtectPasswordConfirmChange = { state.writeProtectPasswordConfirm = it }
                )
                NfcWizardStep.STEP_3_TAP_PROGRESS -> NfcTapProgressSection(
                    operation = state.operation,
                    isBusy = state.isBusy,
                    isAwaitingTag = isAwaitingTag,
                    statusText = state.statusText,
                    isStatusError = state.isStatusError,
                    encodedShares = state.encodedShares,
                    currentShareWriteIdx = state.currentShareWriteIdx,
                    enableReversibleWriteProtect = state.enableReversibleWriteProtect,
                    collectedShares = state.collectedShares,
                    restoreNeedsPassphrase = state.restoreNeedsPassphrase,
                    restorePassphrase = state.restorePassphrase,
                    hasPendingRecoveredKey = state.pendingRecoveredSyncKey != null,
                    pendingRecoveredKeyLength = state.pendingRecoveredSyncKey?.size ?: 0,
                    onRestorePassphraseChange = { state.restorePassphrase = it },
                    onSubmitRestorePassphrase = {
                        state.isBusy = true
                        state.isStatusError = false
                        state.statusText = "正在执行 Argon2id 校验口令并重构密钥..."
                        launchDecryptRestoredShares(
                            scope = scope,
                            snapshot = state.collectedShares,
                            appScope = appScope,
                            passphraseChars = state.restorePassphrase.toCharArray()
                        ) { res ->
                            state.isBusy = false
                            when (res) {
                                is NfcShamirCodec.ReconstructResult.Success -> {
                                    state.restorePassphrase = ""
                                    state.pendingRecoveredSyncKey = res.syncKeyChars
                                    state.statusText = "口令校验通过，请完成二次鉴权后替换本机同步密钥。"
                                }
                                is NfcShamirCodec.ReconstructResult.Failure -> {
                                    state.isStatusError = true
                                    state.statusText = res.reason
                                }
                                is NfcShamirCodec.ReconstructResult.PassphraseRequired -> {
                                    state.isStatusError = true
                                    state.statusText = "请输入恢复口令"
                                }
                            }
                        }
                    },
                    onResetCollectedShares = {
                        state.collectedShares.forEach { it.wipe() }
                        state.collectedShares = emptyList()
                        state.restoreNeedsPassphrase = false
                        state.restorePassphrase = ""
                        state.statusText = ""
                        state.isStatusError = false
                    },
                    onRequestApplyRecoveredKey = {
                        requireNfcReAuth(ReAuthAction.RESTORE_OVERWRITE_SYNC_KEY) {
                            applyRecoveredSyncKey(state, syncKeyStore, onSyncKeyRestored)
                        }
                    },
                    onRestartWriteFlow = {
                        state.wipeAllTransientSecrets()
                        state.currentStep = NfcWizardStep.STEP_1_PLAN
                    }
                )
            }
        }
    }

    if (state.showPinReAuthSheet && onVerifyFallbackPin != null) {
        val action = state.pendingPinReAuthAction ?: ReAuthAction.RESTORE_OVERWRITE_SYNC_KEY
        NfcPinReAuthSheet(
            scope = scope,
            action = action,
            pinAttemptLimiter = pinAttemptLimiter,
            isBusy = state.pinSheetBusy,
            errorMessage = state.pinSheetError,
            onBusyChange = { state.pinSheetBusy = it },
            onErrorChange = { state.pinSheetError = it },
            onDismiss = {
                state.showPinReAuthSheet = false
                state.pendingPinReAuthAction = null
                state.pendingPinReAuthCallback = null
                state.pinSheetError = null
            },
            onVerifyFallbackPin = onVerifyFallbackPin,
            onVerified = {
                val cb = state.pendingPinReAuthCallback
                state.showPinReAuthSheet = false
                state.pendingPinReAuthAction = null
                state.pendingPinReAuthCallback = null
                cb?.invoke()
            }
        )
    }
}
