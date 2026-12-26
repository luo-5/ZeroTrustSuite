package net.zerotrust.authenticator.ui

import android.Manifest
import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.platform.LocalContext
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.zerotrust.authenticator.AuthSecurityPreferences
import net.zerotrust.authenticator.CloudSyncManager
import net.zerotrust.authenticator.EncryptedBackupManager
import net.zerotrust.authenticator.OtpUriParser
import net.zerotrust.authenticator.domain.QrBitmapCodec
import net.zerotrust.authenticator.ui.components.CameraScannerOverlay
import net.zerotrust.authenticator.ui.screens.AuthHomeContent
import net.zerotrust.authenticator.ui.screens.AuthNfcScreen
import net.zerotrust.authenticator.ui.screens.ConflictResolutionScreen
import net.zerotrust.crypto.NfcShamirCodec
import net.zerotrust.crypto.SecureClipboard
import net.zerotrust.ui.components.HardenSensitiveWindow
import net.zerotrust.ui.lock.ZeroTrustLockScreen
import net.zerotrust.ui.security.BiometricReAuthGate
import net.zerotrust.ui.security.ReAuthAction
import net.zerotrust.ui.security.SecurityCenterScreen
import net.zerotrust.ui.sync.CloudVersionPickerScreen
import net.zerotrust.ui.sync.SyncBackupCenterScreen
import net.zerotrust.ui.sync.SyncStatusSummary
import java.text.SimpleDateFormat
import java.util.Arrays
import java.util.Date
import java.util.Locale

@Composable
fun AuthenticatorScreen(
    activity: FragmentActivity,
    uiState: AuthUiState,
    viewModel: AuthenticatorViewModel
) {
    HardenSensitiveWindow()
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }

    var pendingPinAction by remember { mutableStateOf<ReAuthAction?>(null) }
    var pendingPinSuccess by remember { mutableStateOf<(() -> Unit)?>(null) }

    LaunchedEffect(uiState.isLocked) {
        if (uiState.isLocked) {
            viewModel.setPendingExportPayload(null)
            pendingPinAction = null
            pendingPinSuccess = null
        }
    }

    LaunchedEffect(uiState.snackbarMessage) {
        val msg = uiState.snackbarMessage
        if (!msg.isNullOrBlank()) {
            snackbarHostState.showSnackbar(msg)
            viewModel.consumeSnackbar()
        }
    }

    fun requireReAuth(action: ReAuthAction, onVerified: () -> Unit) {
        BiometricReAuthGate.promptReAuth(
            activity = activity,
            action = action,
            onSuccess = onVerified,
            onFallbackToPin = if (uiState.hasPinConfigured) {
                { pendingPinAction = action; pendingPinSuccess = onVerified }
            } else null,
            onError = { err -> viewModel.postMessage(err) }
        )
    }

    val needsClockTick = !uiState.isLocked &&
        (uiState.route == AuthRoute.Home || uiState.route == AuthRoute.ConflictResolution)
    val currentSecondsState = produceState(
        initialValue = System.currentTimeMillis() / 1000L,
        key1 = needsClockTick,
        key2 = lifecycleOwner
    ) {
        if (!needsClockTick) {
            value = System.currentTimeMillis() / 1000L
            return@produceState
        }
        lifecycleOwner.lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (true) {
                val nowMs = System.currentTimeMillis()
                value = nowMs / 1000L
                delay(1000L - (nowMs % 1000L) + 12L)
            }
        }
    }

    val handleScannedQrText: (String) -> Boolean = { qrText ->
        val parsedList = OtpUriParser.parseBatch(qrText)
        if (parsedList.isNotEmpty()) {
            QrBitmapCodec.vibrateFeedback(context)
            viewModel.importQrAccounts(parsedList)
            true
        } else false
    }

    val galleryQrLauncher = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri: Uri? ->
        if (uri != null) {
            scope.launch {
                val decoded = withContext(Dispatchers.Default) { QrBitmapCodec.decodeQrFromImageUri(context, uri) }
                if (decoded.isNullOrBlank() || !handleScannedQrText(decoded)) {
                    viewModel.postMessage("未在所选图片中识别到有效的 2FA 二维码")
                }
            }
        }
    }

    val cameraPermissionLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) viewModel.navigateTo(AuthRoute.QrScanner)
        else viewModel.postMessage("需要相机权限以扫描二维码，也可从相册导入图片")
    }

    val exportBackupLauncher = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val payload = viewModel.consumePendingExportPayload()
        if (uri != null && payload != null) {
            scope.launch {
                runCatching {
                    withContext(Dispatchers.IO) {
                        context.contentResolver.openOutputStream(uri)?.use { os ->
                            os.write(payload.toByteArray(Charsets.UTF_8)); os.flush()
                        } ?: error("无法打开输出文件流")
                    }
                }.onSuccess { viewModel.postMessage("已导出 V3 加密备份文件 (.ztbak)") }
                    .onFailure { err -> viewModel.postMessage("导出备份失败: ${err.message}") }
            }
        }
    }

    val importBackupLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) {
            scope.launch {
                val rawText = withContext(Dispatchers.IO) {
                    context.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
                }
                if (rawText.isNullOrBlank()) viewModel.postMessage("所选备份文件为空")
                else viewModel.importZtbakText(rawText)
            }
        }
    }

    if (uiState.isLocked) {
        ZeroTrustLockScreen(
            activity = activity,
            appTitle = "ZT Auth 身份验证器",
            appSubtitle = "零信任安全锁已保护动态令牌",
            hasPinConfigured = uiState.hasPinConfigured,
            pinAttemptLimiter = viewModel.pinAttemptLimiter,
            strongBiometricEnabled = uiState.strongBiometricEnabled,
            biometricKeyInvalidated = uiState.biometricKeyInvalidated,
            authBoundKeyManager = viewModel.storage.authBoundKeyManager,
            wrappedSecretFrame = viewModel.storage.securityPrefs.getStrongBioWrappedDek(),
            wrappedSecretAad = AuthSecurityPreferences.STRONG_BIO_SECRET_AAD,
            nfcAppScope = NfcShamirCodec.AppScope.AUTH,
            onVerifyPin = viewModel::verifyPin,
            onStrongBiometricUnwrapped = viewModel::onStrongBiometricUnwrapped,
            onBiometricKeyInvalidated = viewModel::onBiometricKeyInvalidated,
            onUnlocked = viewModel::onUnlocked,
            onVerifyPinForRecovery = viewModel::verifyPinForRecovery,
            onRecoverFromZtbak = { raw, key ->
                viewModel.recoverLockedFromZtbak(raw, key).map { count ->
                    "已通过 .ztbak 备份恢复 $count 个账号"
                }
            },
            onRecoverFromCloudWithKey = { key ->
                viewModel.recoverLockedFromCloud(key).map { count ->
                    "已通过云端快照恢复 $count 个账号"
                }
            },
            onOpenRecoveryCenter = {
                viewModel.navigateTo(AuthRoute.SyncCenter)
            }
        )
        return
    }

    BackHandler(enabled = uiState.isSearchActive && uiState.route == AuthRoute.Home) {
        viewModel.setSearchActive(false)
    }

    val filteredAccounts = remember(uiState.accounts, uiState.searchQuery) {
        if (uiState.searchQuery.isBlank()) uiState.accounts
        else uiState.accounts.filter {
            it.issuer.contains(uiState.searchQuery, ignoreCase = true) ||
                it.name.contains(uiState.searchQuery, ignoreCase = true)
        }
    }

    when (uiState.route) {
        AuthRoute.Home -> {
            AuthHomeContent(
                uiState = uiState,
                filteredAccounts = filteredAccounts,
                currentSecondsState = currentSecondsState,
                snackbarHostState = snackbarHostState,
                onSearchActiveChange = viewModel::setSearchActive,
                onSearchQueryChange = viewModel::updateSearchQuery,
                onTogglePrivacyMask = viewModel::togglePrivacyMask,
                onNavigate = viewModel::navigateTo,
                onOpenSheet = viewModel::openSheet,
                onSyncNow = viewModel::syncNow,
                onLockNow = { viewModel.lockVaultNow(isManualTrigger = true) },
                onRequestExportBatchQr = {
                    if (uiState.accounts.isEmpty()) viewModel.postMessage("当前暂无可导出的账号")
                    else requireReAuth(ReAuthAction.EXPORT_PLAIN_QR) { viewModel.openSheet(AuthSheet.MigrationQrExport) }
                },
                onRestorePreOpSnapshot = { requireReAuth(ReAuthAction.RESTORE_VAULT, viewModel::restorePreOpSnapshot) },
                onRequestResetCorruptVault = {
                    requireReAuth(ReAuthAction.RESET_CORRUPT_VAULT) { viewModel.clearVaultErrorAndReset() }
                },
                onCopyAccountCode = { account, code, displayIssuer ->
                    if (code.isBlank() || code == "------") {
                        viewModel.postMessage("密钥格式无效，无法复制验证码")
                    } else {
                        if (uiState.isPrivacyMaskEnabled) viewModel.revealAccountTemporarily(account.id)
                        SecureClipboard.copySensitiveText(context, "验证码", code, 30)
                        viewModel.postMessage("已复制 $displayIssuer 验证码（30秒后自动清除）")
                    }
                },
                onIncrementHotpCounter = viewModel::incrementHotpCounter
            )
            MountActiveAuthSheet(
                uiState = uiState,
                filteredAccounts = filteredAccounts,
                viewModel = viewModel,
                onScanQr = { viewModel.dismissSheet(); cameraPermissionLauncher.launch(Manifest.permission.CAMERA) },
                onPickGallery = { viewModel.dismissSheet(); galleryQrLauncher.launch("image/*") },
                onRequestSingleQrExport = { account ->
                    viewModel.dismissSheet()
                    requireReAuth(ReAuthAction.EXPORT_PLAIN_QR) { viewModel.openSheet(AuthSheet.SingleQrExport(account)) }
                }
            )
        }

        AuthRoute.QrScanner -> CameraScannerOverlay(
            onQrScanned = handleScannedQrText,
            onPickFromGallery = { galleryQrLauncher.launch("image/*") },
            onClose = { viewModel.navigateTo(AuthRoute.Home) }
        )

        AuthRoute.SyncCenter -> SyncBackupCenterScreen(
            activity = activity,
            summary = SyncStatusSummary(
                serverUrl = uiState.serverUrl,
                defaultServerUrl = CloudSyncManager.DEFAULT_SERVER_URL,
                itemCount = uiState.accounts.size,
                itemUnitLabel = "个令牌",
                lastSyncTimeMs = uiState.lastSyncTimeMs,
                highWaterSeq = uiState.highWaterSeq,
                canUndoLastSync = uiState.canUndoLastSync,
                isSyncing = uiState.isSyncing,
                hasRelayAdmissionKey = uiState.hasRelayAdmissionKey,
                statusMessage = uiState.syncStatusMessage,
                isStatusError = uiState.isSyncError
            ),
            syncKeyStore = viewModel.syncCoordinator.getSyncKeyStore(),
            hasPinFallback = uiState.hasPinConfigured,
            pinAttemptLimiter = viewModel.pinAttemptLimiter,
            onVerifyFallbackPin = viewModel::verifyPin,
            onBack = { viewModel.navigateTo(AuthRoute.Home) },
            onSyncNow = viewModel::syncNow,
            onOpenVersionHistory = { viewModel.navigateTo(AuthRoute.VersionPicker) },
            onUndoLastSync = viewModel::undoLastSync,
            onOpenNfcWizard = { viewModel.navigateTo(AuthRoute.NfcWizard) },
            onExportLocalBackup = {
                scope.launch {
                    val exported = withContext(Dispatchers.Default) {
                        val keyChars = viewModel.syncCoordinator.getSyncKeyStore().getOrCreateKeyChars()
                        try {
                            EncryptedBackupManager.exportEncryptedBackup(
                                accounts = uiState.accounts,
                                backupPassword = keyChars,
                                deletedTombstones = viewModel.storage.securityPrefs.getDeletedTombstones()
                            )
                        } finally { Arrays.fill(keyChars, '\u0000') }
                    }
                    viewModel.setPendingExportPayload(exported)
                    val df = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
                    exportBackupLauncher.launch("ZeroTrust_Auth_V3_$df.ztbak")
                }
            },
            onImportLocalBackup = { importBackupLauncher.launch(arrayOf("*/*")) },
            onSaveServerUrl = viewModel::saveServerUrl,
            onResetDefaultServerUrl = viewModel::resetDefaultServerUrl,
            onSaveRelayAdmissionKey = viewModel::saveRelayAdmissionKey,
            onSyncKeyChanged = viewModel::notifySyncKeyChanged
        )

        AuthRoute.VersionPicker -> CloudVersionPickerScreen(
            isLoading = uiState.isSyncing,
            statusMessage = uiState.syncStatusMessage.orEmpty(),
            versions = uiState.remoteVersions,
            totalVersionsOnServer = uiState.totalVersionsOnServer,
            maxVersionsLimit = uiState.maxVersionsLimit,
            onRefresh = viewModel::refreshRemoteVersions,
            onBack = { viewModel.navigateTo(AuthRoute.SyncCenter) },
            onConfirmRestore = { versions, historical ->
                requireReAuth(ReAuthAction.RESTORE_VAULT) { viewModel.pullSelectedVersions(versions, historical) }
            }
        )

        AuthRoute.NfcWizard -> AuthNfcScreen(
            activity = activity,
            accounts = uiState.accounts,
            syncKeyStore = viewModel.syncCoordinator.getSyncKeyStore(),
            hasPinFallback = uiState.hasPinConfigured,
            pinAttemptLimiter = viewModel.pinAttemptLimiter,
            onVerifyFallbackPin = viewModel::verifyPin,
            onBack = { viewModel.navigateTo(AuthRoute.Home) },
            onSyncKeyRestored = viewModel::notifySyncKeyChanged,
            onCompactVaultAccountsRestored = { accounts ->
                requireReAuth(ReAuthAction.RESTORE_VAULT) { viewModel.importNfcCompactAccounts(accounts) }
            }
        )

        AuthRoute.SecurityCenter -> SecurityCenterScreen(
            activity = activity,
            themeMode = uiState.themeMode,
            startupLockEnabled = uiState.startupLockEnabled,
            lockTimeoutOption = uiState.lockTimeoutOption,
            strongBiometricEnabled = uiState.strongBiometricEnabled,
            hasPinConfigured = uiState.hasPinConfigured,
            keyStoreManager = viewModel.storage.v2KeyStoreManager,
            syncKeyStore = viewModel.syncCoordinator.getSyncKeyStore(),
            authBoundKeyManager = viewModel.storage.authBoundKeyManager,
            authBoundSecretAad = AuthSecurityPreferences.STRONG_BIO_SECRET_AAD,
            provideAuthBoundPlainSecret = { viewModel.storage.preparePendingStrongDek() },
            pinAttemptLimiter = viewModel.pinAttemptLimiter,
            onThemeModeChange = viewModel::setThemeMode,
            onStartupLockChange = viewModel::setStartupLockEnabled,
            onLockTimeoutChange = viewModel::setLockTimeoutOption,
            onStrongBiometricEnabled = viewModel::enableStrongBiometric,
            onStrongBiometricDisabled = viewModel::disableStrongBiometric,
            onLockNow = { viewModel.lockVaultNow(isManualTrigger = true) },
            onVerifyPin = viewModel::verifyPin,
            onSaveNewPin = viewModel::saveNewPin,
            onClearPin = viewModel::clearPin,
            onBack = { viewModel.navigateTo(AuthRoute.Home) }
        )

        AuthRoute.ConflictResolution -> {
            val session = uiState.pendingMergeSession
            if (session == null) {
                LaunchedEffect(Unit) { viewModel.navigateTo(AuthRoute.Home) }
            } else {
                ConflictResolutionScreen(
                    session = session,
                    localAccounts = uiState.accounts,
                    localTombstones = viewModel.storage.securityPrefs.getDeletedTombstones(),
                    currentSecondsState = currentSecondsState,
                    isBusy = uiState.isSyncing,
                    activity = activity,
                    isPrivacyMaskEnabled = uiState.isPrivacyMaskEnabled,
                    hasPinFallback = uiState.hasPinConfigured,
                    pinAttemptLimiter = viewModel.pinAttemptLimiter,
                    onVerifyFallbackPin = viewModel::verifyPin,
                    onCancel = viewModel::cancelConflictResolution,
                    onApplyMerge = { add, update, restore ->
                        requireReAuth(ReAuthAction.RESTORE_VAULT) { viewModel.applyResolvedMergePlan(add, update, restore) }
                    }
                )
            }
        }
    }

    if (uiState.pendingIntentAccounts.isNotEmpty()) {
        PendingIntentImportDialog(
            pendingCount = uiState.pendingIntentAccounts.size,
            previewItems = uiState.pendingIntentAccounts.take(5).map {
                "${it.issuer.ifBlank { "未命名服务" }} (${it.name.ifBlank { "默认账号" }}) · ${it.otpType.name}"
            },
            onConfirm = viewModel::confirmPendingIntentImport,
            onDismiss = viewModel::dismissPendingIntentImport
        )
    }

    val activePinAction = pendingPinAction
    if (activePinAction != null) {
        PinReAuthFallbackSheet(
            action = activePinAction,
            pinAttemptLimiter = viewModel.pinAttemptLimiter,
            onVerifyPin = viewModel::verifyPin,
            onVerified = {
                val cb = pendingPinSuccess
                pendingPinAction = null; pendingPinSuccess = null; cb?.invoke()
            },
            onDismiss = { pendingPinAction = null; pendingPinSuccess = null }
        )
    }
}
