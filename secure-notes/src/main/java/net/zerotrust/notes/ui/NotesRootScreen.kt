package net.zerotrust.notes.ui

import net.zerotrust.ui.components.HardenSensitiveWindow
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.launch
import net.zerotrust.crypto.NfcShamirCodec
import net.zerotrust.notes.NotePrivacyPolicy
import net.zerotrust.notes.NotesCloudSyncManager
import net.zerotrust.notes.NotesPreferences
import net.zerotrust.notes.SecureNote
import net.zerotrust.notes.isExpired
import net.zerotrust.notes.ui.dialogs.PrivacyPinSetupDialog
import net.zerotrust.notes.ui.dialogs.PrivacyPinVerificationDialog
import net.zerotrust.notes.ui.screens.KeepMainBoardScreen
import net.zerotrust.notes.ui.screens.KeepNoteEditorScreen
import net.zerotrust.ui.lock.ZeroTrustLockScreen
import net.zerotrust.ui.nfc.NfcColdBackupWizardScreen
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
fun NotesRootScreen(
    activity: FragmentActivity,
    uiState: NotesUiState,
    viewModel: NotesViewModel
) {
    HardenSensitiveWindow()
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }

    var showPinVerifyDialog by remember { mutableStateOf(false) }
    var pendingAfterPinVerify by remember { mutableStateOf<(() -> Unit)?>(null) }
    var showPinSetupDialog by remember { mutableStateOf(false) }
    var pendingAfterPinSetup by remember { mutableStateOf<(() -> Unit)?>(null) }

    LaunchedEffect(uiState.isLocked) {
        if (uiState.isLocked) {
            scope.coroutineContext.cancelChildren()
            viewModel.clearPendingExportStates()
            showPinVerifyDialog = false
            pendingAfterPinVerify = null
            showPinSetupDialog = false
            pendingAfterPinSetup = null
        }
    }

    val editingId = (uiState.route as? NotesRoute.Editor)?.initialNote?.id
    LaunchedEffect(editingId) {
        if (editingId == null && pendingAfterPinVerify != null) {
            showPinVerifyDialog = false
            pendingAfterPinVerify = null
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
        val active = viewModel.sessionCheck()
        val verified = { if (active()) onVerified() }
        BiometricReAuthGate.promptReAuth(
            activity = activity,
            action = action,
            onSuccess = verified,
            onFallbackToPin = if (uiState.hasPinConfigured) {
                { if (active()) { pendingAfterPinVerify = verified; showPinVerifyDialog = true } }
            } else null,
            onError = { err ->
                if (!uiState.hasPinConfigured) {
                    viewModel.postMessage(err)
                }
            }
        )
    }

    fun requirePinSetupIfNeeded(onReady: () -> Unit) {
        if (!uiState.hasPinConfigured && !BiometricReAuthGate.canUseBiometricOrCredential(activity)) {
            pendingAfterPinSetup = onReady
            showPinSetupDialog = true
        } else {
            onReady()
        }
    }

    val importLauncher = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        viewModel.importBackupUri(uri)
    }

    fun requestImport() {
        if (viewModel.uiState.value.isLocked) return
        viewModel.pendingDocuments.requestImport()
        viewModel.launchDocumentPicker { importLauncher.launch(arrayOf("application/octet-stream", "*/*")) }
    }

    val exportFullBackupLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri: Uri? ->
        val payload = viewModel.pendingDocuments.consumeFullBackupPayload()
        if (uri != null && payload == null && !viewModel.uiState.value.isLocked) {
            viewModel.postMessage("备份已失效，请重新导出")
        }
        if (uri != null && payload != null) {
            scope.launch {
                viewModel.exportImport.writeUtf8ToUri(uri, payload.armored, validUntil = payload.validUntil)
                    .onSuccess { viewModel.postMessage("已导出 V3 加密备份文件 (.ztbak)") }
                    .onFailure { err -> viewModel.postMessage("导出备份失败: ${err.message}") }
            }
        }
    }

    val exportMarkdownLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("text/markdown")
    ) { uri: Uri? ->
        val target = viewModel.pendingDocuments.consumeMarkdownExportNote()
        if (uri != null && target != null) {
            scope.launch {
                viewModel.exportImport.writeSingleNoteMarkdownToUri(uri, target)
                    .onSuccess { viewModel.postMessage("已导出单篇 Markdown (.md)") }
                    .onFailure { err -> viewModel.postMessage("导出失败: ${err.message}") }
            }
        }
    }

    val exportZtnoteLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri: Uri? ->
        val target = viewModel.pendingDocuments.consumeZtnoteExportTarget()
        if (target == null) return@rememberLauncherForActivityResult
        if (uri == null) {
            Arrays.fill(target.second, '\u0000')
            return@rememberLauncherForActivityResult
        }
        val active = viewModel.sessionCheck()
        scope.launch {
            viewModel.exportImport.buildSingleNoteEncryptedPayload(target.first, target.second)
                .onSuccess { armored ->
                    if (!active() || target.first.isExpired()) return@onSuccess
                    viewModel.exportImport.writeUtf8ToUri(uri, armored, target.first)
                        .onSuccess { viewModel.postMessage("已导出 V3 加密单篇备份 (.ztnote)") }
                        .onFailure { err -> viewModel.postMessage("写入文件失败: ${err.message}") }
                }
                .onFailure { err -> viewModel.postMessage("加密导出失败: ${err.message}") }
        }.invokeOnCompletion { target.second.fill('\u0000') }
    }

    if (uiState.finishingLock) return
    if (uiState.isLocked) {
        ZeroTrustLockScreen(
            activity = activity,
            appTitle = "ZT Notes 安全记事本",
            appSubtitle = "零信任端到端加密笔记金库",
            hasPinConfigured = uiState.hasPinConfigured,
            pinAttemptLimiter = viewModel.repo.preferences.pinAttemptLimiter,
            strongBiometricEnabled = uiState.strongBiometricEnabled,
            biometricKeyInvalidated = uiState.biometricKeyInvalidated,
            authBoundKeyManager = viewModel.repo.authBoundKeyManager,
            wrappedSecretFrame = viewModel.repo.preferences.getStrongBioWrappedDek(),
            wrappedSecretAad = NotesPreferences.STRONG_BIO_SECRET_AAD,
            nfcAppScope = NfcShamirCodec.AppScope.NOTES,
            onVerifyPin = viewModel::verifyPin,
            onStrongBiometricUnwrapped = viewModel::onStrongBiometricUnwrapped,
            onBiometricKeyInvalidated = viewModel::onBiometricKeyInvalidated,
            onUnlocked = viewModel::onUnlocked,
            onVerifyPinForRecovery = viewModel::verifyPinForRecovery,
            onRecoverFromZtbak = { raw, key ->
                viewModel.recoverLockedFromZtbak(raw, key).map { count ->
                    "已通过 .ztbak 备份恢复 $count 篇记事"
                }
            },
            onRecoverFromCloudWithKey = { key ->
                viewModel.recoverLockedFromCloud(key).map { count ->
                    "已通过云端快照恢复 $count 篇记事"
                }
            },
            onOpenRecoveryCenter = {
                viewModel.navigateTo(NotesRoute.SyncCenter)
            }
        )
        return
    }

    val visibleEditorLabels = remember(uiState.notes, uiState.customLabels, uiState.sessionUnlockedNoteIds) {
        NotePrivacyPolicy.visibleDrawerLabels(
            notes = uiState.notes,
            customLabels = uiState.customLabels,
            sessionUnlockedIds = uiState.sessionUnlockedNoteIds
        )
    }

    when (val route = uiState.route) {
        NotesRoute.Board -> KeepMainBoardScreen(
            uiState = uiState,
            viewModel = viewModel,
            snackbarHostState = snackbarHostState,
            onImportBackupOrNote = {
                requireReAuth(ReAuthAction.RESTORE_VAULT, ::requestImport)
            },
            onRequestReAuth = ::requireReAuth,
            onRequestPinSetupIfNeeded = ::requirePinSetupIfNeeded
        )

        is NotesRoute.Editor -> KeepNoteEditorScreen(
            note = route.initialNote,
            isNewNote = route.isNewNote,
            allLabels = visibleEditorLabels,
            onAddCustomLabel = { tag ->
                val next = viewModel.addCustomLabel(tag)
                NotePrivacyPolicy.visibleDrawerLabels(
                    notes = uiState.notes,
                    customLabels = next,
                    sessionUnlockedIds = uiState.sessionUnlockedNoteIds
                )
            },
            privateAccess = route.initialNote.id in uiState.sessionUnlockedNoteIds,
            checkImageBudget = { viewModel.repo.checkImageBudget(it) },
            onCommitChanges = { snap, dirty, close, result ->
                viewModel.commitEditorChanges(snap, dirty, close, route.isNewNote, result)
            },
            onDirtyDraftChanged = viewModel::updateDirtyEditorDraft,
            onMoveToTrash = viewModel::moveToTrash,
            onDuplicateNote = viewModel::duplicateNote,
            onRequestMarkdownExport = { snap ->
                viewModel.pendingDocuments.setMarkdownExportNote(snap)
                viewModel.launchDocumentPicker {
                    exportMarkdownLauncher.launch(NotesExportImportCoordinator.sanitizeFilename(snap.title, "md"))
                }
            },
            onRequestZtnoteExport = { snap ->
                viewModel.openSheet(NotesSheet.SingleNoteEncryptExport(snap))
            },
            onRequestPrivacyReAuth = { action, verified ->
                val requestedId = route.initialNote.id
                requireReAuth(action) {
                    val active = viewModel.uiState.value
                    val current = (active.route as? NotesRoute.Editor)?.initialNote
                    if (!active.isLocked && current != null && current.id == requestedId && !current.isExpired()) verified()
                }
            }
        )

        NotesRoute.SyncCenter -> SyncBackupCenterScreen(
            activity = activity,
            summary = SyncStatusSummary(
                serverUrl = uiState.serverUrl,
                defaultServerUrl = NotesCloudSyncManager.DEFAULT_SERVER_URL,
                itemCount = uiState.notes.size,
                itemUnitLabel = "篇记事",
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
            pinAttemptLimiter = viewModel.repo.preferences.pinAttemptLimiter,
            onVerifyFallbackPin = viewModel::verifyPin,
            onBack = { viewModel.navigateTo(NotesRoute.Board) },
            onSyncNow = viewModel::syncNow,
            onOpenVersionHistory = { viewModel.navigateTo(NotesRoute.VersionPicker) },
            onUndoLastSync = viewModel::undoLastSync,
            onOpenNfcWizard = { viewModel.navigateTo(NotesRoute.NfcWizard) },
            onExportLocalBackup = {
                val active = viewModel.sessionCheck()
                scope.launch {
                    viewModel.exportImport.buildFullBackupPayload()
                        .onSuccess { payload ->
                            if (!active()) return@onSuccess
                            viewModel.pendingDocuments.setFullBackupPayload(payload)
                            val df = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
                            viewModel.launchDocumentPicker {
                                exportFullBackupLauncher.launch("ZeroTrust_Notes_V3_$df.ztbak")
                            }
                        }
                        .onFailure { err -> viewModel.postMessage("导出准备失败: ${err.message}") }
                }
            },
            onImportLocalBackup = ::requestImport,
            relayProfiles = viewModel.syncCoordinator.relayProfiles,
            emergencyKit = viewModel.emergencyKit,
            autoSync = uiState.autoSync,
            onAutoSyncChange = viewModel::setAutoSync,
            onSyncKeyChanged = viewModel::notifySyncKeyChanged
        )

        NotesRoute.VersionPicker -> uiState.versionPreview?.let { preview ->
            net.zerotrust.notes.ui.screens.NotesVersionDiffScreen(preview, viewModel::closePreview) {
                requireReAuth(ReAuthAction.RESTORE_VAULT) { viewModel.restorePreview(preview) }
            }
        } ?: CloudVersionPickerScreen(
            onCompare = viewModel::compareVersion,
            isLoading = uiState.isSyncing,
            statusMessage = uiState.syncStatusMessage.orEmpty(),
            versions = uiState.remoteVersions,
            totalVersionsOnServer = uiState.totalVersionsOnServer,
            maxVersionsLimit = uiState.maxVersionsLimit,
            onRefresh = viewModel::refreshRemoteVersions,
            onBack = { viewModel.navigateTo(NotesRoute.SyncCenter) },
            onConfirmRestore = { versions, historical ->
                requireReAuth(ReAuthAction.RESTORE_VAULT) { viewModel.pullSelectedVersions(versions, historical) }
            }
        )

        NotesRoute.NfcWizard -> NfcColdBackupWizardScreen(
            activity = activity,
            appScope = NfcShamirCodec.AppScope.NOTES,
            syncKeyStore = viewModel.syncCoordinator.getSyncKeyStore(),
            hasPinFallback = uiState.hasPinConfigured,
            pinAttemptLimiter = viewModel.repo.preferences.pinAttemptLimiter,
            onVerifyFallbackPin = viewModel::verifyPin,
            onBack = { viewModel.navigateTo(NotesRoute.Board) },
            onSyncKeyRestored = viewModel::notifySyncKeyChanged
        )

        NotesRoute.SecurityCenter -> SecurityCenterScreen(
            activity = activity,
            themeMode = uiState.themeMode,
            startupLockEnabled = uiState.startupLockEnabled,
            lockTimeoutOption = uiState.lockTimeoutOption,
            strongBiometricEnabled = uiState.strongBiometricEnabled,
            hasPinConfigured = uiState.hasPinConfigured,
            keyStoreManager = viewModel.repo.v2KeyStoreManager,
            syncKeyStore = viewModel.syncCoordinator.getSyncKeyStore(),
            authBoundKeyManager = viewModel.repo.authBoundKeyManager,
            authBoundSecretAad = NotesPreferences.STRONG_BIO_SECRET_AAD,
            provideAuthBoundPlainSecret = { viewModel.repo.preparePendingStrongDek() },
            pinAttemptLimiter = viewModel.repo.preferences.pinAttemptLimiter,
            onThemeModeChange = viewModel::setThemeMode,
            onStartupLockChange = viewModel::setStartupLockEnabled,
            onLockTimeoutChange = viewModel::setLockTimeoutOption,
            onStrongBiometricEnabled = viewModel::enableStrongBiometric,
            onStrongBiometricDisabled = viewModel::disableStrongBiometric,
            onLockNow = { viewModel.lockVaultNow(isManualTrigger = true) },
            onVerifyPin = viewModel::verifyPin,
            onSaveNewPin = viewModel::saveNewPin,
            onClearPin = viewModel::clearPin,
            onBack = { viewModel.navigateTo(NotesRoute.Board) }
        )
    }

    NotesSheetsHost(
        uiState = uiState,
        requireReAuth = ::requireReAuth,
        viewModel = viewModel,
        onLaunchSingleNoteExport = { snap, passChars ->
            viewModel.pendingDocuments.setZtnoteExportTarget(snap, passChars)
            viewModel.launchDocumentPicker {
                exportZtnoteLauncher.launch(NotesExportImportCoordinator.sanitizeFilename(snap.title, "ztnote"))
            }
        }
    )

    if (showPinVerifyDialog) {
        PrivacyPinVerificationDialog(
            repo = viewModel.repo,
            onDismiss = { showPinVerifyDialog = false; pendingAfterPinVerify = null },
            onVerified = {
                val cb = pendingAfterPinVerify
                showPinVerifyDialog = false
                pendingAfterPinVerify = null
                cb?.invoke()
            }
        )
    }

    if (showPinSetupDialog) {
        PrivacyPinSetupDialog(
            repo = viewModel.repo,
            onDismiss = { showPinSetupDialog = false; pendingAfterPinSetup = null },
            onSetupSuccess = {
                val cb = pendingAfterPinSetup
                showPinSetupDialog = false
                pendingAfterPinSetup = null
                viewModel.notifyPinConfigured()
                viewModel.postMessage("私密安全 PIN 码设置成功")
                cb?.invoke()
            }
        )
    }
}
