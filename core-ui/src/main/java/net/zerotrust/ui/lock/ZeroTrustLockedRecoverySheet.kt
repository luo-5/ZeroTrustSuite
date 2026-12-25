package net.zerotrust.ui.lock

import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.zerotrust.crypto.NfcShamirCodec
import net.zerotrust.crypto.NfcTagHelper
import net.zerotrust.sync.RelayApiClient
import net.zerotrust.ui.components.HardenSensitiveWindow
import net.zerotrust.ui.theme.LocalZeroTrustColors
import java.util.Arrays
import java.util.concurrent.atomic.AtomicBoolean

enum class RecoveryPinOutcome {
    UNLOCKED_DIRECTLY,
    OPEN_RESTRICTED_RECOVERY,
    INVALID_PIN
}

object LockRecoveryGate {
    enum class RecoveryEntryDecision {
        REQUIRE_PIN_FIRST,
        OPEN_RESTRICTED_LOCKED_RECOVERY
    }

    fun decideRecoveryEntry(
        hasPinConfigured: Boolean,
        biometricKeyInvalidated: Boolean
    ): RecoveryEntryDecision {
        return if (hasPinConfigured) {
            RecoveryEntryDecision.REQUIRE_PIN_FIRST
        } else {
            RecoveryEntryDecision.OPEN_RESTRICTED_LOCKED_RECOVERY
        }
    }
}

private enum class LockedRecoveryMode {
    ZTBAK,
    CLOUD_KEY,
    NFC_SHAMIR
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
internal fun ZeroTrustLockedRecoverySheet(
    activity: FragmentActivity,
    nfcAppScope: NfcShamirCodec.AppScope?,
    onRecoverFromZtbak: (suspend (rawZtbakText: String, keyChars: CharArray) -> Result<String>)?,
    onRecoverFromCloudWithKey: (suspend (syncKeyChars: CharArray) -> Result<String>)?,
    onRecovered: () -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val colors = LocalZeroTrustColors.current
    val scope = rememberCoroutineScope()
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    var mode by remember {
        mutableStateOf(
            if (onRecoverFromZtbak != null) LockedRecoveryMode.ZTBAK else LockedRecoveryMode.CLOUD_KEY
        )
    }
    var selectedZtbakText by remember { mutableStateOf<String?>(null) }
    var selectedFileName by remember { mutableStateOf<String?>(null) }
    var keyInput by remember { mutableStateOf("") }
    var showKey by remember { mutableStateOf(false) }
    var isBusy by remember { mutableStateOf(false) }
    var statusText by remember { mutableStateOf<String?>(null) }
    var isError by remember { mutableStateOf(false) }

    var collectedShares by remember { mutableStateOf<List<NfcShamirCodec.ParsedShareHeader>>(emptyList()) }
    var shamirNeedsPassphrase by remember { mutableStateOf(false) }
    var shamirPassphrase by remember { mutableStateOf("") }
    var recoveredShamirKey by remember { mutableStateOf<CharArray?>(null) }
    val handlingTag = remember { AtomicBoolean(false) }

    fun wipeAllSecrets() {
        keyInput = ""
        shamirPassphrase = ""
        selectedZtbakText = null
        collectedShares.forEach { it.wipe() }
        collectedShares = emptyList()
        recoveredShamirKey?.let { Arrays.fill(it, '\u0000') }
        recoveredShamirKey = null
    }

    DisposableEffect(Unit) {
        onDispose {
            NfcTagHelper.disableReaderMode(activity)
            wipeAllSecrets()
        }
    }

    val awaitingNfc = mode == LockedRecoveryMode.NFC_SHAMIR &&
        nfcAppScope != null &&
        !isBusy &&
        !shamirNeedsPassphrase &&
        recoveredShamirKey == null &&
        NfcTagHelper.isNfcEnabled(context)

    DisposableEffect(awaitingNfc, activity, nfcAppScope) {
        val scopeArg = nfcAppScope
        if (awaitingNfc && scopeArg != null) {
            NfcTagHelper.enableReaderMode(activity) { tag ->
                dispatchLockedShamirTag(
                    tag = tag,
                    expectedScope = scopeArg,
                    handlingTag = handlingTag,
                    scope = scope,
                    collectedShares = collectedShares,
                    onSharesUpdated = { collectedShares = it },
                    onKeyRecovered = { recovered ->
                        recoveredShamirKey?.let { Arrays.fill(it, '\u0000') }
                        recoveredShamirKey = recovered
                    },
                    onNeedsPassphrase = { shamirNeedsPassphrase = true },
                    onStatus = { msg, err -> statusText = msg; isError = err }
                )
            }
        } else {
            NfcTagHelper.disableReaderMode(activity)
        }
        onDispose { NfcTagHelper.disableReaderMode(activity) }
    }

    val ztbakPickerLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            isBusy = true
            isError = false
            val readRes = withContext(Dispatchers.IO) {
                runCatching {
                    context.contentResolver.openInputStream(uri)?.use { stream ->
                        RelayApiClient.readBoundedUtf8(stream)
                    } ?: error("无法读取所选文件")
                }
            }
            isBusy = false
            readRes.onSuccess { text ->
                selectedZtbakText = text
                selectedFileName = uri.lastPathSegment ?: "backup.ztbak"
                statusText = "已载入备份文件，请输入对应同步密钥或恢复口令后执行解锁恢复"
            }.onFailure { err ->
                isError = true
                statusText = err.message ?: "读取备份文件失败"
            }
        }
    }

    fun launchRecoveryTask(loadingMsg: String, block: suspend () -> Result<String>) {
        isBusy = true; isError = false; statusText = loadingMsg
        scope.launch {
            val res = block()
            isBusy = false
            res.onSuccess {
                wipeAllSecrets()
                onRecovered()
            }.onFailure { err ->
                isError = true
                statusText = err.message ?: "恢复失败"
            }
        }
    }

    ModalBottomSheet(
        onDismissRequest = {
            if (!isBusy) {
                wipeAllSecrets()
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
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text("受限锁定恢复中心", style = MaterialTheme.typography.titleLarge, color = colors.textPrimary)
            Text(
                text = "当前金库保持锁定，仅允许凭已知同步密钥、Shamir 分片或 .ztbak 备份完成验证与重置恢复。",
                style = MaterialTheme.typography.bodySmall,
                color = colors.textSecondary
            )

            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                if (onRecoverFromZtbak != null) {
                    FilterChip(
                        selected = mode == LockedRecoveryMode.ZTBAK,
                        onClick = { mode = LockedRecoveryMode.ZTBAK; statusText = null; isError = false },
                        label = { Text("导入 .ztbak") }
                    )
                }
                if (onRecoverFromCloudWithKey != null) {
                    FilterChip(
                        selected = mode == LockedRecoveryMode.CLOUD_KEY,
                        onClick = { mode = LockedRecoveryMode.CLOUD_KEY; statusText = null; isError = false },
                        label = { Text("同步密钥云端恢复") }
                    )
                }
                if (nfcAppScope != null && onRecoverFromCloudWithKey != null) {
                    FilterChip(
                        selected = mode == LockedRecoveryMode.NFC_SHAMIR,
                        onClick = { mode = LockedRecoveryMode.NFC_SHAMIR; statusText = null; isError = false },
                        label = { Text("NFC Shamir 分片") }
                    )
                }
            }

            when (mode) {
                LockedRecoveryMode.ZTBAK -> if (onRecoverFromZtbak != null) {
                    LockedZtbakRecoveryBody(
                        selectedFileName = selectedFileName,
                        hasZtbakText = !selectedZtbakText.isNullOrBlank(),
                        keyInput = keyInput,
                        showKey = showKey,
                        isBusy = isBusy,
                        onPickFile = { ztbakPickerLauncher.launch(arrayOf("application/octet-stream", "*/*")) },
                        onKeyInputChange = { keyInput = it; isError = false },
                        onToggleShowKey = { showKey = !showKey },
                        onSubmit = {
                            val rawText = selectedZtbakText ?: return@LockedZtbakRecoveryBody
                            val chars = keyInput.trim().toCharArray()
                            keyInput = ""
                            launchRecoveryTask("正在校验并解密备份...") {
                                try {
                                    withContext(Dispatchers.Default) { onRecoverFromZtbak(rawText, chars) }
                                } finally {
                                    Arrays.fill(chars, '\u0000')
                                }
                            }
                        }
                    )
                }
                LockedRecoveryMode.CLOUD_KEY -> if (onRecoverFromCloudWithKey != null) {
                    LockedCloudKeyRecoveryBody(
                        keyInput = keyInput,
                        showKey = showKey,
                        isBusy = isBusy,
                        onKeyInputChange = { keyInput = it; isError = false },
                        onToggleShowKey = { showKey = !showKey },
                        onSubmit = {
                            val chars = keyInput.trim().toCharArray()
                            keyInput = ""
                            launchRecoveryTask("正在验证同步密钥并拉取云端快照...") {
                                try {
                                    withContext(Dispatchers.Default) { onRecoverFromCloudWithKey(chars) }
                                } finally {
                                    Arrays.fill(chars, '\u0000')
                                }
                            }
                        }
                    )
                }
                LockedRecoveryMode.NFC_SHAMIR -> if (nfcAppScope != null && onRecoverFromCloudWithKey != null) {
                    LockedShamirRecoveryBody(
                        context = context,
                        shamirNeedsPassphrase = shamirNeedsPassphrase,
                        hasRecoveredKey = recoveredShamirKey != null,
                        shamirPassphrase = shamirPassphrase,
                        isBusy = isBusy,
                        onPassphraseChange = { shamirPassphrase = it },
                        onUnlockShamirPassphrase = {
                            val passChars = shamirPassphrase.toCharArray()
                            shamirPassphrase = ""
                            isBusy = true
                            scope.launch {
                                val res = try {
                                    withContext(Dispatchers.Default) {
                                        NfcShamirCodec.reconstructSyncKey(collectedShares, nfcAppScope, passChars)
                                    }
                                } finally {
                                    Arrays.fill(passChars, '\u0000')
                                }
                                isBusy = false
                                when (res) {
                                    is NfcShamirCodec.ReconstructResult.Success -> {
                                        recoveredShamirKey?.let { Arrays.fill(it, '\u0000') }
                                        recoveredShamirKey = res.syncKeyChars
                                        shamirNeedsPassphrase = false
                                        isError = false
                                        statusText = "已重构同步密钥，可立即执行云端恢复"
                                    }
                                    is NfcShamirCodec.ReconstructResult.Failure -> {
                                        isError = true; statusText = res.reason
                                    }
                                    is NfcShamirCodec.ReconstructResult.PassphraseRequired -> Unit
                                }
                            }
                        },
                        onRecoverFromCloud = {
                            val copy = recoveredShamirKey?.clone() ?: return@LockedShamirRecoveryBody
                            launchRecoveryTask("正在凭重构密钥拉取云端快照...") {
                                try {
                                    withContext(Dispatchers.Default) { onRecoverFromCloudWithKey(copy) }
                                } finally {
                                    Arrays.fill(copy, '\u0000')
                                }
                            }
                        }
                    )
                }
            }

            if (!statusText.isNullOrBlank()) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = if (isError) colors.dangerContainer else colors.surfaceContainer,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = statusText!!,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (isError) colors.onDangerContainer else colors.textPrimary,
                        modifier = Modifier.padding(12.dp)
                    )
                }
            }

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                OutlinedButton(
                    enabled = !isBusy,
                    onClick = { wipeAllSecrets(); onDismiss() },
                    modifier = Modifier.fillMaxWidth()
                ) { Text("返回锁屏") }
            }
            Spacer(modifier = Modifier.height(6.dp))
        }
    }
}
