package net.zerotrust.authenticator.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.CloudSync
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Nfc
import androidx.compose.material.icons.rounded.QrCode2
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Sync
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.unit.dp
import net.zerotrust.authenticator.AccountPolicy
import net.zerotrust.authenticator.TotpAccount
import net.zerotrust.authenticator.ui.AuthRoute
import net.zerotrust.authenticator.ui.AuthSheet
import net.zerotrust.authenticator.ui.AuthUiState
import net.zerotrust.authenticator.ui.components.AccountCard
import net.zerotrust.ui.components.EmptyVaultPlaceholder
import net.zerotrust.ui.components.VaultCorruptionBanner
import net.zerotrust.ui.theme.LocalZeroTrustColors

/**
 * 方案 A（极致简洁单页流）主页容器：
 * - 顶栏仅保留 3 个清晰矢量图标：搜索 / 防窥遮罩切换 / 安全与同步枢纽（长按枢纽或标题可快捷锁定）
 * - 右下角 `+` FAB 弹出 3 项添加方式 Sheet
 */
@OptIn(ExperimentalMaterial3Api::class, ExperimentalFoundationApi::class)
@Composable
fun AuthHomeContent(
    uiState: AuthUiState,
    filteredAccounts: List<TotpAccount>,
    tags: List<String>,
    selectedTag: String?,
    onSelectTag: (String?) -> Unit,
    currentSecondsState: State<Long>,
    snackbarHostState: SnackbarHostState,
    onSearchActiveChange: (Boolean) -> Unit,
    onSearchQueryChange: (String) -> Unit,
    onTogglePrivacyMask: () -> Unit,
    onNavigate: (AuthRoute) -> Unit,
    onOpenSheet: (AuthSheet) -> Unit,
    onSyncNow: () -> Unit,
    onLockNow: () -> Unit,
    onRequestExportBatchQr: () -> Unit,
    onRestorePreOpSnapshot: () -> Unit,
    onRequestResetCorruptVault: () -> Unit,
    onCopyAccountCode: (TotpAccount, String, String) -> Unit,
    onIncrementHotpCounter: (String) -> Unit
) {
    val colors = LocalZeroTrustColors.current
    val haptic = LocalHapticFeedback.current
    val listState = rememberLazyListState()
    var showHubMenu by remember { mutableStateOf(false) }
    val searchFocusRequester = remember { FocusRequester() }
    val activeCount = remember(uiState.accounts) { uiState.accounts.count { !it.isTrashed } }
    val trashedCount = (uiState.accounts.size - activeCount).coerceAtLeast(0)
    val countLabel = AccountPolicy.homeCountLabel(
        activeCount, filteredAccounts.size, selectedTag != null || uiState.searchQuery.isNotBlank()
    )

    LaunchedEffect(uiState.isSearchActive) {
        if (uiState.isSearchActive) {
            runCatching { searchFocusRequester.requestFocus() }
        }
    }

    Scaffold(
        containerColor = colors.background,
        snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
        topBar = {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = colors.background,
                    titleContentColor = colors.textPrimary,
                    actionIconContentColor = colors.textPrimary
                ),
                title = {
                    if (uiState.isSearchActive) {
                        Surface(
                            color = colors.surfaceContainer,
                            shape = RoundedCornerShape(24.dp),
                            border = BorderStroke(1.dp, colors.primary),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(42.dp)
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxSize()
                                    .padding(horizontal = 14.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Icon(Icons.Rounded.Search, contentDescription = null, tint = colors.primary, modifier = Modifier.size(18.dp))
                                Spacer(modifier = Modifier.width(8.dp))
                                Box(modifier = Modifier.weight(1f), contentAlignment = Alignment.CenterStart) {
                                    if (uiState.searchQuery.isEmpty()) {
                                        Text("搜索服务商或账号...", style = MaterialTheme.typography.bodyMedium, color = colors.textMuted)
                                    }
                                    BasicTextField(
                                        value = uiState.searchQuery,
                                        onValueChange = onSearchQueryChange,
                                        singleLine = true,
                                        textStyle = MaterialTheme.typography.bodyMedium.copy(color = colors.textPrimary),
                                        cursorBrush = SolidColor(colors.primary),
                                        modifier = Modifier.fillMaxWidth().focusRequester(searchFocusRequester)
                                    )
                                }
                                if (uiState.searchQuery.isNotBlank()) {
                                    Text(
                                        text = "${filteredAccounts.size}/$activeCount",
                                        style = MaterialTheme.typography.labelSmall.copy(fontFeatureSettings = "tnum"),
                                        color = colors.textMuted,
                                        modifier = Modifier.padding(end = 4.dp)
                                    )
                                }
                                IconButton(onClick = { onSearchActiveChange(false) }, modifier = Modifier.size(28.dp)) {
                                    Icon(Icons.Rounded.Close, contentDescription = "关闭搜索", tint = colors.textMuted, modifier = Modifier.size(18.dp))
                                }
                            }
                        }
                    } else {
                        Column(
                            modifier = Modifier.combinedClickable(
                                onClick = {},
                                onLongClick = {
                                    haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                    onLockNow()
                                }
                            )
                        ) {
                            Text(text = "身份验证器", style = MaterialTheme.typography.titleLarge)
                            Text(
                                text = countLabel,
                                style = MaterialTheme.typography.labelSmall.copy(fontFeatureSettings = "tnum"),
                                color = colors.textMuted
                            )
                        }
                    }
                },
                actions = {
                    if (!uiState.isSearchActive) {
                        IconButton(onClick = { onSearchActiveChange(true) }) {
                            Icon(Icons.Rounded.Search, contentDescription = "搜索")
                        }
                        IconButton(onClick = onTogglePrivacyMask) {
                            Icon(
                                imageVector = if (uiState.isPrivacyMaskEnabled) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                contentDescription = "防窥遮罩",
                                tint = if (uiState.isPrivacyMaskEnabled) colors.primary else colors.textPrimary
                            )
                        }
                        Box {
                            Surface(
                                shape = CircleShape,
                                color = colors.surfaceContainerLow,
                                modifier = Modifier
                                    .padding(end = 6.dp)
                                    .size(40.dp)
                                    .combinedClickable(
                                        onClick = { showHubMenu = true },
                                        onLongClick = {
                                            haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                            onLockNow()
                                        }
                                    )
                            ) {
                                Box(contentAlignment = Alignment.Center) {
                                    net.zerotrust.ui.sync.SyncHubBadge(uiState.autoSync, uiState.isSyncing) {
                                        Icon(
                                            imageVector = Icons.Rounded.Shield,
                                            contentDescription = "安全与同步枢纽",
                                            tint = colors.primary
                                        )
                                    }
                                }
                            }
                            DropdownMenu(
                                expanded = showHubMenu,
                                onDismissRequest = { showHubMenu = false },
                                containerColor = colors.surfaceContainerLow
                            ) {
                                DropdownMenuItem(
                                    text = { Text("立即云端同步") },
                                    leadingIcon = { Icon(Icons.Rounded.Sync, contentDescription = null, tint = colors.primary) },
                                    onClick = {
                                        showHubMenu = false
                                        onSyncNow()
                                    }
                                )
                                DropdownMenuItem(
                                    text = { Text("云同步与备份中心") },
                                    leadingIcon = { Icon(Icons.Rounded.CloudSync, contentDescription = null, tint = colors.primary) },
                                    onClick = {
                                        showHubMenu = false
                                        onNavigate(AuthRoute.SyncCenter)
                                    }
                                )
                                DropdownMenuItem(
                                    text = { Text("NFC 冷备份与分片") },
                                    leadingIcon = { Icon(Icons.Rounded.Nfc, contentDescription = null, tint = colors.primary) },
                                    onClick = {
                                        showHubMenu = false
                                        onNavigate(AuthRoute.NfcWizard)
                                    }
                                )
                                DropdownMenuItem(
                                    text = { Text("安全与外观中心") },
                                    leadingIcon = { Icon(Icons.Rounded.Security, contentDescription = null, tint = colors.primary) },
                                    onClick = {
                                        showHubMenu = false
                                        onNavigate(AuthRoute.SecurityCenter)
                                    }
                                )
                                DropdownMenuItem(
                                    text = { Text("批量导出迁移二维码") },
                                    leadingIcon = { Icon(Icons.Rounded.QrCode2, contentDescription = null) },
                                    onClick = {
                                        showHubMenu = false
                                        onRequestExportBatchQr()
                                    }
                                )
                                DropdownMenuItem(
                                    text = { Text(if (trashedCount > 0) "回收站 ($trashedCount)" else "回收站") },
                                    leadingIcon = { Icon(Icons.Rounded.Delete, contentDescription = null) },
                                    onClick = {
                                        showHubMenu = false
                                        onNavigate(AuthRoute.Trash)
                                    }
                                )
                                HorizontalDivider(color = colors.outlineVariant)
                                DropdownMenuItem(
                                    text = { Text("立即锁定应用") },
                                    leadingIcon = { Icon(Icons.Rounded.Lock, contentDescription = null, tint = colors.warning) },
                                    onClick = {
                                        showHubMenu = false
                                        onLockNow()
                                    }
                                )
                            }
                        }
                    }
                }
            )
        },
        floatingActionButton = {
            if (!uiState.isSearchActive) {
                FloatingActionButton(
                    onClick = { onOpenSheet(AuthSheet.AddMethod) },
                    containerColor = colors.primary,
                    contentColor = colors.onPrimary,
                    shape = CircleShape
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Add,
                        contentDescription = "添加账号"
                    )
                }
            }
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
        ) {
            if (uiState.isSyncing) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }

            if (uiState.vaultError != null) {
                VaultCorruptionBanner(
                    errorMessage = uiState.vaultError,
                    hasPreOpSnapshot = uiState.canUndoLastSync,
                    snapshotTimestampMs = uiState.preOpSnapshotTimestampMs,
                    onRestorePreOpSnapshot = onRestorePreOpSnapshot,
                    onOpenBackupRecovery = { onNavigate(AuthRoute.SyncCenter) },
                    onRequestAuthenticatedReset = onRequestResetCorruptVault,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp)
                )
            }

            AccountTagStrip(tags, selectedTag, onSelectTag)
            if (filteredAccounts.isEmpty()) {
                EmptyVaultPlaceholder(
                    icon = if (uiState.searchQuery.isNotEmpty()) Icons.Rounded.Search else Icons.Rounded.Lock,
                    title = if (uiState.searchQuery.isNotEmpty()) "未找到匹配账号" else "暂无动态验证码",
                    description = if (uiState.searchQuery.isNotEmpty()) {
                        "请尝试其他服务商、账号或标签关键字"
                    } else {
                        "点击右下角 + 号扫描二维码、从相册识别或手动输入密钥"
                    },
                    primaryActionLabel = if (uiState.searchQuery.isEmpty()) "添加账号" else "清除搜索",
                    onPrimaryAction = {
                        if (uiState.searchQuery.isEmpty()) {
                            onOpenSheet(AuthSheet.AddMethod)
                        } else {
                            onSearchActiveChange(false)
                        }
                    }
                )
            } else {
                LazyColumn(
                    state = listState,
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(horizontal = 16.dp),
                    contentPadding = PaddingValues(top = 6.dp, bottom = 92.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    items(
                        items = filteredAccounts,
                        key = { it.id },
                        contentType = { "totp_card" }
                    ) { account ->
                        val isMasked = uiState.isPrivacyMaskEnabled && uiState.tempRevealedAccountId != account.id
                        AccountCard(
                            account = account,
                            currentSecondsState = currentSecondsState,
                            isMasked = isMasked,
                            onCopyCode = { code, displayIssuer ->
                                onCopyAccountCode(account, code, displayIssuer)
                            },
                            onLongPressActions = {
                                onOpenSheet(AuthSheet.AccountActions(account.id))
                            },
                            onIncrementCounter = {
                                onIncrementHotpCounter(account.id)
                            }
                        )
                    }
                }
            }
        }
    }
}
