package net.zerotrust.authenticator.ui.screens

import android.content.Intent
import android.provider.Settings
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Nfc
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.zerotrust.authenticator.AuthSecurityPreferences
import net.zerotrust.authenticator.TotpAccount
import net.zerotrust.authenticator.nfc.NfcCompactVaultCodec
import net.zerotrust.crypto.NfcTagHelper
import net.zerotrust.crypto.PinAttemptLimiter
import net.zerotrust.crypto.SyncKeyStore
import net.zerotrust.ui.components.HardenSensitiveWindow
import net.zerotrust.ui.components.SectionCard
import net.zerotrust.ui.nfc.NfcHardwareBanner
import net.zerotrust.ui.security.BiometricReAuthGate
import net.zerotrust.ui.security.PassphraseInputSheet
import net.zerotrust.ui.security.ReAuthAction
import net.zerotrust.ui.security.SecretInputMode
import net.zerotrust.ui.theme.LocalZeroTrustColors
import java.util.Arrays
import java.util.concurrent.atomic.AtomicBoolean

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun CompactVaultNfcScreen(
    activity: FragmentActivity,
    accounts: List<TotpAccount>,
    syncKeyStore: SyncKeyStore,
    hasPinFallback: Boolean = false,
    pinAttemptLimiter: PinAttemptLimiter? = null,
    onVerifyFallbackPin: (suspend (CharArray) -> Boolean)? = null,
    onSwitchToShamir: () -> Unit,
    onBack: () -> Unit,
    onAccountsRestored: (List<TotpAccount>) -> Unit
) {
    val colors = LocalZeroTrustColors.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val scope = rememberCoroutineScope()
    val handlingTag = remember { AtomicBoolean(false) }

    HardenSensitiveWindow()

    var nfcSupported by remember { mutableStateOf(NfcTagHelper.isNfcSupported(activity)) }
    var nfcEnabled by remember { mutableStateOf(NfcTagHelper.isNfcEnabled(activity)) }

    DisposableEffect(lifecycleOwner, activity) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                nfcSupported = NfcTagHelper.isNfcSupported(activity)
                nfcEnabled = NfcTagHelper.isNfcEnabled(activity)
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    var showWritePinFallback by remember { mutableStateOf(false) }
    var writePinBusy by remember { mutableStateOf(false) }
    var writePinError by remember { mutableStateOf<String?>(null) }

    var action by remember { mutableStateOf(CompactVaultAction.WRITE) }
    var useSyncKey by remember { mutableStateOf(true) }
    var customPass by remember { mutableStateOf("") }
    var showPass by remember { mutableStateOf(false) }
    var isBusy by remember { mutableStateOf(false) }
    var statusText by remember { mutableStateOf("") }
    var isError by remember { mutableStateOf(false) }

    var encodedCards by remember { mutableStateOf<List<NfcCompactVaultCodec.EncodedVaultCard>>(emptyList()) }
    var writeIdx by remember { mutableIntStateOf(0) }
    var writtenUids by remember { mutableStateOf<Set<String>>(emptySet()) }
    var collectedShards by remember { mutableStateOf<List<NfcCompactVaultCodec.ParsedVaultShard>>(emptyList()) }
    var readComplete by remember { mutableStateOf(false) }

    val estimate = remember(accounts) {
        if (accounts.isEmpty()) null else NfcCompactVaultCodec.estimateSize(accounts)
    }

    fun wipeSecrets() {
        encodedCards.forEach { it.wipe() }
        encodedCards = emptyList()
        collectedShards.forEach { it.wipe() }
        collectedShards = emptyList()
        customPass = ""
    }

    val awaitingTag = !isBusy && nfcSupported && nfcEnabled && when (action) {
        CompactVaultAction.WRITE -> encodedCards.isNotEmpty() && writeIdx < encodedCards.size
        CompactVaultAction.READ -> !readComplete
    }

    DisposableEffect(awaitingTag, activity, action, encodedCards, writeIdx, writtenUids, collectedShards) {
        if (awaitingTag) {
            NfcTagHelper.enableReaderMode(activity) { tag ->
                dispatchCompactVaultTag(
                    tag = tag,
                    action = action,
                    handlingTag = handlingTag,
                    scope = scope,
                    encodedCards = encodedCards,
                    writeIdx = writeIdx,
                    writtenUids = writtenUids,
                    collectedShards = collectedShards,
                    onWriteProgress = { nextIdx, nextUids, status, err ->
                        writeIdx = nextIdx; writtenUids = nextUids; statusText = status; isError = err
                    },
                    onReadProgress = { nextShards, complete, status, err ->
                        collectedShards = nextShards; readComplete = complete; statusText = status; isError = err
                    },
                    onStatus = { status, err -> statusText = status; isError = err }
                )
            }
        } else {
            NfcTagHelper.disableReaderMode(activity)
        }
        onDispose { NfcTagHelper.disableReaderMode(activity) }
    }

    DisposableEffect(Unit) { onDispose { wipeSecrets() } }
    BackHandler(enabled = !isBusy) { wipeSecrets(); onBack() }

    Scaffold(
        containerColor = colors.background,
        topBar = {
            TopAppBar(
                title = { Text("离线 2FA 紧凑冷备卡 (V2)") },
                navigationIcon = {
                    IconButton(onClick = { wipeSecrets(); onBack() }, enabled = !isBusy) {
                        Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "返回")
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
            AuthNfcModeBar(selected = AuthNfcMode.COMPACT_VAULT, onSelect = {
                if (it == AuthNfcMode.SHAMIR_WIZARD) {
                    wipeSecrets()
                    onSwitchToShamir()
                }
            })

            NfcHardwareBanner(
                nfcSupported = nfcSupported,
                nfcEnabled = nfcEnabled,
                onOpenNfcSettings = { activity.startActivity(Intent(Settings.ACTION_NFC_SETTINGS)) },
                onRefreshStatus = {
                    nfcSupported = NfcTagHelper.isNfcSupported(activity)
                    nfcEnabled = NfcTagHelper.isNfcEnabled(activity)
                }
            )

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                FilterChip(
                    selected = action == CompactVaultAction.WRITE,
                    onClick = { action = CompactVaultAction.WRITE; wipeSecrets(); writeIdx = 0; readComplete = false; statusText = "" },
                    label = { Text("写入冷备卡") },
                    modifier = Modifier.weight(1f)
                )
                FilterChip(
                    selected = action == CompactVaultAction.READ,
                    onClick = { action = CompactVaultAction.READ; wipeSecrets(); writeIdx = 0; readComplete = false; statusText = "" },
                    label = { Text("读卡恢复合并") },
                    modifier = Modifier.weight(1f)
                )
            }

            SectionCard(
                title = if (action == CompactVaultAction.WRITE) "全量紧凑二进制 V2 编码" else "读取 V1 / V2 紧凑冷备卡",
                subtitle = if (estimate != null) {
                    "当前 ${estimate.accountCount} 个账号预计占用 ${estimate.cardsRequired} 张 NTAG216（首卡 ${estimate.firstCardNdefBytes}B）"
                } else {
                    "支持读取历史 V1 与新版 V2 紧凑冷备卡，恢复后接入统一冲突对比合并"
                },
                icon = Icons.Rounded.Nfc
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text("使用当前同步主密钥加解密", style = MaterialTheme.typography.bodyMedium, color = colors.textPrimary)
                    Switch(checked = useSyncKey, onCheckedChange = { useSyncKey = it })
                }

                if (!useSyncKey) {
                    OutlinedTextField(
                        value = customPass,
                        onValueChange = { customPass = it },
                        label = { Text("独立卡片口令（至少 6 位）") },
                        singleLine = true,
                        visualTransformation = if (showPass) VisualTransformation.None else PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Password,
                            autoCorrectEnabled = false
                        ),
                        trailingIcon = {
                            IconButton(onClick = { showPass = !showPass }) {
                                Icon(if (showPass) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility, contentDescription = null)
                            }
                        },
                        modifier = Modifier.fillMaxWidth()
                    )
                }

                if (action == CompactVaultAction.WRITE) {
                    val startWriteEncode: () -> Unit = {
                        isBusy = true; isError = false; statusText = "正在读取密钥并执行 Argon2id 加密..."
                        scope.launch {
                            val keyRes = loadCompactVaultPassChars(useSyncKey, syncKeyStore, customPass)
                            if (keyRes.isFailure) {
                                isBusy = false; isError = true
                                statusText = keyRes.exceptionOrNull()?.message ?: "无法读取同步密钥"
                                return@launch
                            }
                            val passChars = keyRes.getOrThrow()
                            val res = try {
                                if (passChars.size < 6) {
                                    isError = true
                                    statusText = "加密口令至少需要 6 位"
                                    return@launch
                                }
                                runCatching {
                                    withContext(Dispatchers.Default) {
                                        NfcCompactVaultCodec.encodeEncryptedVaultCards(accounts, passChars)
                                    }
                                }
                            } finally {
                                passChars.fill('\u0000')
                                isBusy = false
                            }
                            res.onSuccess { cards ->
                                encodedCards.forEach { it.wipe() }; encodedCards = cards; writeIdx = 0; writtenUids = emptySet()
                                statusText = "已准备就绪（共 ${cards.size} 张），请将 NTAG216 贴近手机 NFC 区域"
                            }.onFailure { err -> isError = true; statusText = err.message ?: "生成冷备帧失败" }
                        }
                    }
                    Button(
                        enabled = !isBusy && accounts.isNotEmpty(),
                        onClick = {
                            BiometricReAuthGate.promptReAuth(
                                activity = activity,
                                action = ReAuthAction.EXPORT_ENCRYPTED_BACKUP,
                                onSuccess = startWriteEncode,
                                onFallbackToPin = if (hasPinFallback && onVerifyFallbackPin != null) {
                                    { writePinError = null; showWritePinFallback = true }
                                } else null,
                                onError = { err -> isError = true; statusText = err }
                            )
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("生成 V2 冷备数据并等待贴卡") }

                    if (showWritePinFallback && onVerifyFallbackPin != null) {
                        PassphraseInputSheet(
                            title = ReAuthAction.EXPORT_ENCRYPTED_BACKUP.promptTitle,
                            subtitle = "请输入安全 PIN 码以授权写入紧凑 NFC 冷备卡",
                            mode = SecretInputMode.NUMERIC_PIN,
                            minLength = AuthSecurityPreferences.MIN_PIN_LENGTH,
                            pinAttemptLimiter = pinAttemptLimiter,
                            isBusy = writePinBusy,
                            errorMessage = writePinError,
                            onDismiss = { showWritePinFallback = false; writePinError = null },
                            onSubmit = { pinChars ->
                                writePinBusy = true; writePinError = null
                                scope.launch {
                                    val ok = try { onVerifyFallbackPin(pinChars) } finally { Arrays.fill(pinChars, '\u0000') }
                                    writePinBusy = false
                                    if (ok) { showWritePinFallback = false; startWriteEncode() }
                                    else { writePinError = "PIN 码校验失败，请重试" }
                                }
                            }
                        )
                    }
                } else {
                    if (readComplete) {
                        Button(
                            enabled = !isBusy,
                            onClick = {
                                isBusy = true; isError = false; statusText = "正在读取密钥并执行 Argon2id 解密..."
                                scope.launch {
                                    val keyRes = loadCompactVaultPassChars(useSyncKey, syncKeyStore, customPass)
                                    if (keyRes.isFailure) {
                                        isBusy = false; isError = true
                                        statusText = keyRes.exceptionOrNull()?.message ?: "无法读取同步密钥"
                                        return@launch
                                    }
                                    val passChars = keyRes.getOrThrow()
                                    val res = try {
                                        withContext(Dispatchers.Default) {
                                            NfcCompactVaultCodec.decodeEncryptedVaultCards(collectedShards, passChars)
                                        }
                                    } finally {
                                        passChars.fill('\u0000')
                                        isBusy = false
                                    }
                                    res.onSuccess { restored -> wipeSecrets(); onAccountsRestored(restored) }
                                        .onFailure { err -> isError = true; statusText = err.message ?: "解密失败" }
                                }
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) { Text("解密并进入合并对比") }
                    }
                    OutlinedButton(
                        enabled = !isBusy && collectedShards.isNotEmpty(),
                        onClick = { collectedShards.forEach { it.wipe() }; collectedShards = emptyList(); readComplete = false; statusText = "已清空已读分卷，可重新贴卡" },
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("重新读卡") }
                }

                if (statusText.isNotBlank()) {
                    Surface(shape = RoundedCornerShape(12.dp), color = if (isError) colors.dangerContainer else colors.surfaceContainer, modifier = Modifier.fillMaxWidth()) {
                        Text(text = statusText, style = MaterialTheme.typography.bodySmall, color = if (isError) colors.onDangerContainer else colors.textPrimary, modifier = Modifier.padding(12.dp))
                    }
                }
            }
        }
    }
}
