package net.zerotrust.ui.nfc

import androidx.compose.runtime.Composable
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import net.zerotrust.crypto.NfcShamirCodec
import net.zerotrust.ui.security.ReAuthAction
import java.util.Arrays
import java.util.concurrent.atomic.AtomicBoolean

@Stable
internal class NfcWizardSessionState {
    var currentStep by mutableStateOf(NfcWizardStep.STEP_1_PLAN)
    var operation by mutableStateOf(NfcWizardOperation.BACKUP_SHAMIR_KEY)
    var selectedThreshold by mutableIntStateOf(2)
    var selectedTotalShares by mutableIntStateOf(3)

    var usePassphraseHardening by mutableStateOf(true)
    var passphrase by mutableStateOf("")
    var passphraseConfirm by mutableStateOf("")
    var enableReversibleWriteProtect by mutableStateOf(false)
    var writeProtectPassword by mutableStateOf("")
    var writeProtectPasswordConfirm by mutableStateOf("")

    var isBusy by mutableStateOf(false)
    var statusText by mutableStateOf("")
    var isStatusError by mutableStateOf(false)
    val isHandlingTag = AtomicBoolean(false)

    var encodedShares by mutableStateOf<List<NfcShamirCodec.EncodedShareCard>>(emptyList())
    var currentShareWriteIdx by mutableIntStateOf(0)
    var writtenUids by mutableStateOf<Set<String>>(emptySet())
    var activeWriteProtectPwdBytes by mutableStateOf<ByteArray?>(null)

    var collectedShares by mutableStateOf<List<NfcShamirCodec.ParsedShareHeader>>(emptyList())
    var restoreNeedsPassphrase by mutableStateOf(false)
    var restorePassphrase by mutableStateOf("")
    var pendingRecoveredSyncKey by mutableStateOf<CharArray?>(null)

    var showPinReAuthSheet by mutableStateOf(false)
    var pendingPinReAuthAction by mutableStateOf<ReAuthAction?>(null)
    var pendingPinReAuthCallback by mutableStateOf<(() -> Unit)?>(null)
    var pinSheetBusy by mutableStateOf(false)
    var pinSheetError by mutableStateOf<String?>(null)

    fun validateStep2(): NfcValidationResult {
        val pChars = passphrase.toCharArray()
        val pcChars = passphraseConfirm.toCharArray()
        val wChars = writeProtectPassword.toCharArray()
        val wcChars = writeProtectPasswordConfirm.toCharArray()
        return try {
            NfcWizardValidator.validateStep2Config(
                operation = operation,
                threshold = selectedThreshold,
                totalShares = selectedTotalShares,
                usePassphraseHardening = usePassphraseHardening,
                passphraseChars = pChars,
                passphraseConfirmChars = pcChars,
                enableReversibleWriteProtect = enableReversibleWriteProtect,
                writeProtectPwdChars = wChars,
                writeProtectPwdConfirmChars = wcChars
            )
        } finally {
            Arrays.fill(pChars, '\u0000')
            Arrays.fill(pcChars, '\u0000')
            Arrays.fill(wChars, '\u0000')
            Arrays.fill(wcChars, '\u0000')
        }
    }

    fun isAwaitingTag(nfcSupported: Boolean, nfcEnabled: Boolean): Boolean {
        if (currentStep != NfcWizardStep.STEP_3_TAP_PROGRESS || !nfcSupported || !nfcEnabled || isBusy) {
            return false
        }
        return when (operation) {
            NfcWizardOperation.BACKUP_SHAMIR_KEY -> encodedShares.isNotEmpty() && currentShareWriteIdx < encodedShares.size
            NfcWizardOperation.RESTORE_SHAMIR_KEY -> !restoreNeedsPassphrase && pendingRecoveredSyncKey == null
            NfcWizardOperation.CLEAR_WRITE_PROTECTION -> activeWriteProtectPwdBytes != null
        }
    }

    fun applyTagUpdate(update: TagExecutionUpdate) {
        when (update) {
            is TagExecutionUpdate.WriteDone -> {
                writtenUids = writtenUids + update.writtenUid
                currentShareWriteIdx = update.nextIndex
                isStatusError = false
                statusText = update.status
            }
            is TagExecutionUpdate.ShareReadProgress -> {
                collectedShares = collectedShares + update.share
                isStatusError = false
                statusText = update.status
            }
            is TagExecutionUpdate.RestoreNeedPassphrase -> {
                collectedShares = collectedShares + update.share
                restoreNeedsPassphrase = true
                isStatusError = false
                statusText = update.status
            }
            is TagExecutionUpdate.RestoreKeyReady -> {
                collectedShares = collectedShares + update.share
                pendingRecoveredSyncKey = update.syncKeyChars
                isStatusError = false
                statusText = update.status
            }
            is TagExecutionUpdate.Info -> {
                isStatusError = false
                statusText = update.status
            }
            is TagExecutionUpdate.Error -> {
                isStatusError = true
                statusText = update.status
            }
        }
    }

    fun wipeAllTransientSecrets() {
        encodedShares.forEach { it.wipe() }
        encodedShares = emptyList()
        currentShareWriteIdx = 0
        writtenUids = emptySet()
        activeWriteProtectPwdBytes?.let { Arrays.fill(it, 0.toByte()) }
        activeWriteProtectPwdBytes = null

        collectedShares.forEach { it.wipe() }
        collectedShares = emptyList()
        restoreNeedsPassphrase = false
        restorePassphrase = ""

        pendingRecoveredSyncKey?.let { Arrays.fill(it, '\u0000') }
        pendingRecoveredSyncKey = null

        passphrase = ""
        passphraseConfirm = ""
        writeProtectPassword = ""
        writeProtectPasswordConfirm = ""
        showPinReAuthSheet = false
        pendingPinReAuthAction = null
        pendingPinReAuthCallback = null
        pinSheetError = null
    }
}

@Composable
internal fun rememberNfcWizardSessionState(): NfcWizardSessionState {
    return remember { NfcWizardSessionState() }
}
