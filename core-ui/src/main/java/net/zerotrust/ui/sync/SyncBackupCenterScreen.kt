package net.zerotrust.ui.sync

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.FileDownload
import androidx.compose.material.icons.rounded.FileUpload
import androidx.compose.material.icons.rounded.Nfc
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.zerotrust.crypto.PinAttemptLimiter
import net.zerotrust.crypto.SyncKeyStore
import net.zerotrust.ui.components.HardenSensitiveWindow
import net.zerotrust.ui.components.SectionCard
import net.zerotrust.ui.security.BiometricReAuthGate
import net.zerotrust.ui.security.PassphraseInputSheet
import net.zerotrust.ui.security.ReAuthAction
import net.zerotrust.ui.security.SecretInputMode
import net.zerotrust.ui.security.checkLockoutState
import net.zerotrust.ui.theme.LocalZeroTrustColors
import java.util.Arrays

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SyncBackupCenterScreen(
    activity: FragmentActivity,
    summary: SyncStatusSummary,
    syncKeyStore: SyncKeyStore,
    emergencyKit: EmergencyKitExport,
    autoSync: net.zerotrust.sync.AutoSyncStatus,
    onAutoSyncChange: (net.zerotrust.sync.AutoSyncPolicy) -> Unit,
    hasPinFallback: Boolean = false,
    pinAttemptLimiter: PinAttemptLimiter? = null,
    onVerifyFallbackPin: (suspend (CharArray) -> Boolean)? = null,
    onBack: () -> Unit,
    onSyncNow: () -> Unit,
    onOpenVersionHistory: () -> Unit,
    onUndoLastSync: () -> Unit,
    onOpenNfcWizard: () -> Unit,
    onExportLocalBackup: () -> Unit,
    onImportLocalBackup: () -> Unit,
    relayProfiles: net.zerotrust.sync.RelayProfileStore,
    onSyncKeyChanged: () -> Unit,
    additionalBackupActions: @Composable () -> Unit = {}
) {
    val colors = LocalZeroTrustColors.current
    val scope = rememberCoroutineScope()
    var showUndoConfirm by remember { mutableStateOf(false) }

    var pendingReAuthAction by remember { mutableStateOf<ReAuthAction?>(null) }
    var pendingPinSuccessCallback by remember { mutableStateOf<(() -> Unit)?>(null) }
    var pinSheetBusy by remember { mutableStateOf(false) }
    var pinSheetError by remember { mutableStateOf<String?>(null) }
    var reAuthNotice by remember { mutableStateOf<String?>(null) }

    HardenSensitiveWindow()

    fun requireReAuth(action: ReAuthAction, onAuthenticated: () -> Unit) {
        reAuthNotice = null
        BiometricReAuthGate.promptReAuth(
            activity = activity,
            action = action,
            onSuccess = onAuthenticated,
            onFallbackToPin = if (hasPinFallback && onVerifyFallbackPin != null) {
                {
                    pendingReAuthAction = action
                    pendingPinSuccessCallback = onAuthenticated
                    pinSheetError = null
                }
            } else {
                null
            },
            onError = { err -> reAuthNotice = err }
        )
    }

    BackHandler(enabled = !summary.isSyncing, onBack = onBack)

    Scaffold(
        containerColor = colors.background,
        topBar = {
            TopAppBar(
                title = {
                    Text(
                        text = "云同步与备份中心",
                        style = MaterialTheme.typography.titleLarge
                    )
                },
                navigationIcon = {
                    IconButton(onClick = onBack, enabled = !summary.isSyncing) {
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
            val effectiveSummary = if (reAuthNotice != null && summary.statusMessage.isNullOrBlank()) {
                summary.copy(statusMessage = reAuthNotice, isStatusError = true)
            } else {
                summary
            }
            SyncStatusSummaryCard(
                summary = effectiveSummary,
                onSyncNow = onSyncNow,
                onOpenVersionHistory = onOpenVersionHistory,
                onRequestUndoLastSync = { showUndoConfirm = true }
            )

            AutoSyncPolicySection(autoSync, summary.isSyncing, onAutoSyncChange, ::requireReAuth)

            SectionCard(
                title = "离线备份与物理冷备",
                subtitle = "支持 NFC Shamir 门限分片卡与本地加密 .ztbak 文件",
                icon = Icons.Rounded.Nfc
            ) {
                FilledTonalButton(
                    onClick = onOpenNfcWizard,
                    enabled = !summary.isSyncing,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Nfc,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("NFC 冷备份与 Shamir 分片")
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    OutlinedButton(
                        onClick = {
                            requireReAuth(ReAuthAction.EXPORT_ENCRYPTED_BACKUP) {
                                onExportLocalBackup()
                            }
                        },
                        enabled = !summary.isSyncing,
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.FileUpload,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("导出备份")
                    }

                    OutlinedButton(
                        onClick = { requireReAuth(ReAuthAction.RESTORE_VAULT, onImportLocalBackup) },
                        enabled = !summary.isSyncing,
                        modifier = Modifier.weight(1f)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.FileDownload,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("导入备份")
                    }
                }
                additionalBackupActions()
                EmergencyKitAction(emergencyKit, !summary.isSyncing, summary.hasRelayAdmissionKey, ::requireReAuth)
            }

            SyncAdvancedSection(
                syncKeyStore = syncKeyStore,
                isBusy = summary.isSyncing,
                onRequestReAuth = ::requireReAuth,
                relayProfiles = relayProfiles,
                onSyncKeyChanged = onSyncKeyChanged
            )
        }
    }

    if (showUndoConfirm) {
        AlertDialog(
            onDismissRequest = { showUndoConfirm = false },
            containerColor = colors.surface,
            title = {
                HardenSensitiveWindow()
                Text("确认撤销上次同步或合并？")
            },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState())
                ) {
                    Text(
                        text = "将从本地操作前加密快照还原数据状态，撤销最近一次云端拉取或合并带来的变更。",
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.textSecondary
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        showUndoConfirm = false
                        requireReAuth(ReAuthAction.RESTORE_VAULT, onUndoLastSync)
                    }
                ) {
                    Text("确认撤销")
                }
            },
            dismissButton = {
                TextButton(onClick = { showUndoConfirm = false }) {
                    Text("取消")
                }
            }
        )
    }

    val activePinAction = pendingReAuthAction
    if (activePinAction != null && onVerifyFallbackPin != null) {
        PassphraseInputSheet(
            title = activePinAction.promptTitle,
            subtitle = "生物识别不可用，请输入安全 PIN 码完成核验",
            mode = SecretInputMode.NUMERIC_PIN,
            minLength = 4,
            confirmLabel = "验证继续",
            isBusy = pinSheetBusy,
            errorMessage = pinSheetError,
            pinAttemptLimiter = pinAttemptLimiter,
            onDismiss = {
                pendingReAuthAction = null
                pendingPinSuccessCallback = null
                pinSheetError = null
            },
            onSubmit = { pinChars ->
                pinSheetBusy = true
                pinSheetError = null
                scope.launch {
                    val ok = try {
                        withContext(Dispatchers.Default) { onVerifyFallbackPin(pinChars) }
                    } finally {
                        Arrays.fill(pinChars, '\u0000')
                    }
                    pinSheetBusy = false
                    if (ok) {
                        val cb = pendingPinSuccessCallback
                        pendingReAuthAction = null
                        pendingPinSuccessCallback = null
                        cb?.invoke()
                    } else {
                        val st = pinAttemptLimiter?.checkLockoutState()
                        pinSheetError = if (st != null && st.isLockedOut) "尝试次数过多，已进入防暴力破解冷却" else "PIN 码校验失败，请重试"
                    }
                }
            }
        )
    }
}
