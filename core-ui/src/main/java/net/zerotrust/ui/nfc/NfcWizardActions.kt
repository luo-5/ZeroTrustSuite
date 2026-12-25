package net.zerotrust.ui.nfc

import android.nfc.Tag
import androidx.compose.runtime.Composable
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.zerotrust.crypto.NfcShamirCodec
import net.zerotrust.crypto.PinAttemptLimiter
import net.zerotrust.crypto.SyncKeyStore
import net.zerotrust.ui.security.PassphraseInputSheet
import net.zerotrust.ui.security.ReAuthAction
import net.zerotrust.ui.security.SecretInputMode
import net.zerotrust.ui.security.checkLockoutState
import java.util.Arrays

internal fun handleDiscoveredWizardTag(
    tag: Tag,
    state: NfcWizardSessionState,
    scope: CoroutineScope,
    appScope: NfcShamirCodec.AppScope
) {
    if (!state.isHandlingTag.compareAndSet(false, true)) return
    scope.launch {
        try {
            val update = executeNfcWizardTag(
                tag = tag,
                operation = state.operation,
                appScope = appScope,
                encodedShares = state.encodedShares,
                currentShareWriteIdx = state.currentShareWriteIdx,
                writtenUids = state.writtenUids,
                enableReversibleWriteProtect = state.enableReversibleWriteProtect,
                writeProtectPwdBytes = state.activeWriteProtectPwdBytes,
                collectedShares = state.collectedShares
            )
            state.applyTagUpdate(update)
        } finally {
            state.isHandlingTag.set(false)
        }
    }
}

internal fun applyRecoveredSyncKey(
    state: NfcWizardSessionState,
    syncKeyStore: SyncKeyStore,
    onSyncKeyRestored: () -> Unit
) {
    val recovered = state.pendingRecoveredSyncKey ?: return
    val saved = syncKeyStore.saveKey(recovered)
    Arrays.fill(recovered, '\u0000')
    state.pendingRecoveredSyncKey = null
    if (saved) {
        state.wipeAllTransientSecrets()
        onSyncKeyRestored()
    } else {
        state.isStatusError = true
        state.statusText = "保存还原后的同步密钥失败"
    }
}

internal fun prepareAndEnterWizardStep3(
    state: NfcWizardSessionState,
    step2Validation: NfcValidationResult,
    nfcReady: Boolean,
    scope: CoroutineScope,
    syncKeyStore: SyncKeyStore,
    appScope: NfcShamirCodec.AppScope
) {
    val advanceCheck = NfcWizardValidator.canAdvanceToStep(
        current = state.currentStep,
        target = NfcWizardStep.STEP_3_TAP_PROGRESS,
        operation = state.operation,
        step2Validation = step2Validation,
        nfcReady = nfcReady
    )
    if (advanceCheck is NfcValidationResult.Invalid) {
        state.isStatusError = true
        state.statusText = advanceCheck.reason
        return
    }
    state.isStatusError = false
    state.statusText = ""

    when (state.operation) {
        NfcWizardOperation.RESTORE_SHAMIR_KEY -> state.currentStep = NfcWizardStep.STEP_3_TAP_PROGRESS
        NfcWizardOperation.CLEAR_WRITE_PROTECTION -> {
            val pwdChars = state.writeProtectPassword.toCharArray()
            try {
                state.activeWriteProtectPwdBytes?.let { Arrays.fill(it, 0.toByte()) }
                state.activeWriteProtectPwdBytes = NfcWizardValidator.deriveNtagPwdBytes(pwdChars)
                state.writeProtectPassword = ""
                state.currentStep = NfcWizardStep.STEP_3_TAP_PROGRESS
            } finally {
                Arrays.fill(pwdChars, '\u0000')
            }
        }
        NfcWizardOperation.BACKUP_SHAMIR_KEY -> {
            state.isBusy = true
            state.statusText = if (state.usePassphraseHardening) {
                "正在执行 Argon2id 加固并拆分 Shamir 分片..."
            } else {
                "正在拆分 Shamir 分片..."
            }
            val passChars = if (state.usePassphraseHardening) state.passphrase.toCharArray() else null
            val wpChars = if (state.enableReversibleWriteProtect) state.writeProtectPassword.toCharArray() else null
            if (wpChars != null) {
                state.activeWriteProtectPwdBytes?.let { Arrays.fill(it, 0.toByte()) }
                state.activeWriteProtectPwdBytes = NfcWizardValidator.deriveNtagPwdBytes(wpChars)
                Arrays.fill(wpChars, '\u0000')
            }
            launchCreateShamirShareCards(
                scope = scope,
                syncKeyStore = syncKeyStore,
                appScope = appScope,
                threshold = state.selectedThreshold,
                totalShares = state.selectedTotalShares,
                passChars = passChars
            ) { result ->
                state.isBusy = false
                result.onSuccess { cards ->
                    state.encodedShares = cards
                    state.currentShareWriteIdx = 0
                    state.writtenUids = emptySet()
                    state.passphrase = ""
                    state.passphraseConfirm = ""
                    state.writeProtectPassword = ""
                    state.writeProtectPasswordConfirm = ""
                    state.currentStep = NfcWizardStep.STEP_3_TAP_PROGRESS
                    state.statusText = "分片已就绪，请贴入第 1 / ${cards.size} 张 NFC 卡片"
                    state.isStatusError = false
                }.onFailure { err ->
                    state.isStatusError = true
                    state.statusText = err.message ?: "生成分片失败"
                }
            }
        }
    }
}

internal fun launchCreateShamirShareCards(
    scope: CoroutineScope,
    syncKeyStore: SyncKeyStore,
    appScope: NfcShamirCodec.AppScope,
    threshold: Int,
    totalShares: Int,
    passChars: CharArray?,
    onResult: (Result<List<NfcShamirCodec.EncodedShareCard>>) -> Unit
) {
    scope.launch {
        val result = try {
            val cards = withContext(Dispatchers.Default) {
                val keyChars = syncKeyStore.getOrCreateKeyChars()
                try {
                    NfcShamirCodec.createShareCards(
                        syncKeyChars = keyChars,
                        appScope = appScope,
                        threshold = threshold,
                        totalShares = totalShares,
                        passphraseChars = passChars
                    )
                } finally {
                    Arrays.fill(keyChars, '\u0000')
                    passChars?.let { Arrays.fill(it, '\u0000') }
                }
            }
            Result.success(cards)
        } catch (e: Exception) {
            passChars?.let { Arrays.fill(it, '\u0000') }
            Result.failure(e)
        }
        onResult(result)
    }
}

internal fun launchDecryptRestoredShares(
    scope: CoroutineScope,
    snapshot: List<NfcShamirCodec.ParsedShareHeader>,
    appScope: NfcShamirCodec.AppScope,
    passphraseChars: CharArray,
    onResult: (NfcShamirCodec.ReconstructResult) -> Unit
) {
    scope.launch {
        val res = withContext(Dispatchers.Default) {
            try {
                NfcShamirCodec.reconstructSyncKey(
                    collectedShares = snapshot,
                    expectedScope = appScope,
                    passphraseChars = passphraseChars
                )
            } finally {
                Arrays.fill(passphraseChars, '\u0000')
            }
        }
        onResult(res)
    }
}

@Composable
internal fun NfcPinReAuthSheet(
    scope: CoroutineScope,
    action: ReAuthAction,
    pinAttemptLimiter: PinAttemptLimiter?,
    isBusy: Boolean,
    errorMessage: String?,
    onBusyChange: (Boolean) -> Unit,
    onErrorChange: (String?) -> Unit,
    onDismiss: () -> Unit,
    onVerifyFallbackPin: suspend (CharArray) -> Boolean,
    onVerified: () -> Unit
) {
    PassphraseInputSheet(
        title = action.promptTitle,
        subtitle = "生物识别不可用，请输入安全 PIN 码完成核验",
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
                val ok = try {
                    withContext(Dispatchers.Default) { onVerifyFallbackPin(pinChars) }
                } finally {
                    Arrays.fill(pinChars, '\u0000')
                }
                onBusyChange(false)
                if (ok) {
                    onVerified()
                } else {
                    val st = pinAttemptLimiter?.checkLockoutState()
                    onErrorChange(
                        if (st != null && st.isLockedOut) "尝试次数过多，已进入防暴力破解冷却"
                        else "PIN 码校验失败"
                    )
                }
            }
        }
    )
}
