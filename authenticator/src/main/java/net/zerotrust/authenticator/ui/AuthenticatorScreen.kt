package net.zerotrust.authenticator.ui

import android.Manifest
import android.net.Uri
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.SnackbarResult
import androidx.compose.material3.SnackbarDuration
import net.zerotrust.authenticator.AccountPolicy
import net.zerotrust.authenticator.ui.screens.AccountTrashScreen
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
            pendingPinAction = null
            pendingPinSuccess = null
        }
    }

    LaunchedEffect(uiState.snackbarMessage, uiState.undoTrashId) {
        val msg = uiState.snackbarMessage
        if (!msg.isNullOrBlank()) {
            val undoId = uiState.undoTrashId?.takeIf { msg == "已移入回收站" }
            val result = snackbarHostState.showSnackbar(
                msg, actionLabel = undoId?.let { "撤销" }, duration = SnackbarDuration.Short
            )
            viewModel.consumeSnackbar()
            if (undoId != null && result == SnackbarResult.ActionPerformed) viewModel.restoreFromTrash(undoId)
        }
    }

    fun requireReAuth(action: ReAuthAction, onVerified: () -> Unit) {
        val active = viewModel.sessionCheck()
        val verified = { if (active()) onVerified() }
        BiometricReAuthGate.promptReAuth(
            activity = activity,
            action = action,
            onSuccess = verified,
            onFallbackToPin = if (uiState.hasPinConfigured) {
                { if (active()) { pendingPinAction = action; pendingPinSuccess = verified } }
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

    val files = viewModel.files
    val exportBackupLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { files.saveSelected(it, plaintext = false) }
    val exportUriLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("text/plain")
    ) { files.saveSelected(it, plaintext = true) }
    val importBackupLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument(), files::importSelected
    )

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

    var chosenTag by remember { mutableStateOf<String?>(null) }
    val active = remember(uiState.accounts) { uiState.accounts.filterNot { it.isTrashed } }
    val tags = remember(active) { AccountPolicy.tags(active) }
    val selected = chosenTag?.takeIf { it in tags }
    val filteredAccounts = remember(active, uiState.searchQuery, selected) {
        AccountPolicy.filter(active, uiState.searchQuery, selected)
    }

    when (uiState.route) {
        AuthRoute.Trash -> AccountTrashScreen(
            uiState.accounts, snackbarHostState,
            onBack = { viewModel.navigateTo(AuthRoute.Home) },
            onRestore = viewModel::restoreFromTrash,
            onDelete = { ids -> requireReAuth(ReAuthAction.PERMANENT_DELETE) { viewModel.emptyTrash(ids) } }
        )
        AuthRoute.Home -> {
            AuthHomeContent(
                uiState = uiState,
                filteredAccounts = filteredAccounts,
                currentSecondsState = currentSecondsState,
                snackbarHostState = snackbarHostState,
                tags = tags, selectedTag = selected, onSelectTag = { chosenTag = it },
                onSearchActiveChange = viewModel::setSearchActive,
                onSearchQueryChange = viewModel::updateSearchQuery,
                onTogglePrivacyMask = viewModel::togglePrivacyMask,
                onNavigate = viewModel::navigateTo,
                onOpenSheet = viewModel::openSheet,
                onSyncNow = viewModel::syncNow,
                onLockNow = { viewModel.lockVaultNow(isManualTrigger = true) },
                onRequestExportBatchQr = {
                    if (active.isEmpty()) viewModel.postMessage("当前暂无可导出的账号")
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
                itemCount = active.size,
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
                files.prepareExport(plaintext = false) { exportBackupLauncher.launch(it) }
            },
            onImportLocalBackup = { files.requestImport { importBackupLauncher.launch(arrayOf("*/*")) } },
            additionalBackupActions = {
                TokenTransferActions(uiState, files, ::requireReAuth) {
                    files.prepareExport(plaintext = true) { exportUriLauncher.launch(it) }
                }
            },
            relayProfiles = viewModel.syncCoordinator.relayProfiles,
            emergencyKit = viewModel.emergencyKit,
            autoSync = uiState.autoSync,
            onAutoSyncChange = viewModel::setAutoSync,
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
            accounts = active,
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
