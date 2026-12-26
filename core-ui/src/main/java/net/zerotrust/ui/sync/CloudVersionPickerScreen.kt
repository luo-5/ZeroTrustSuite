package net.zerotrust.ui.sync

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.CloudDownload
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import net.zerotrust.sync.RelayApiClient
import net.zerotrust.ui.components.BadgeTone
import net.zerotrust.ui.components.EmptyVaultPlaceholder
import net.zerotrust.ui.components.HardenSensitiveWindow
import net.zerotrust.ui.components.SecurityStatusBadge
import net.zerotrust.ui.components.VaultFormatters
import net.zerotrust.ui.theme.LocalZeroTrustColors
import net.zerotrust.ui.theme.MonospaceTabularStyle

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CloudVersionPickerScreen(
    isLoading: Boolean,
    statusMessage: String,
    versions: List<RelayApiClient.RemoteVersionMeta>,
    totalVersionsOnServer: Int,
    maxVersionsLimit: Int,
    onRefresh: () -> Unit,
    onBack: () -> Unit,
    onCompare: ((RelayApiClient.RemoteVersionMeta, Boolean) -> Unit)? = null,
    onConfirmRestore: (selected: List<RelayApiClient.RemoteVersionMeta>, allowHistoricalRestore: Boolean) -> Unit
) {
    val colors = LocalZeroTrustColors.current
    val selectedIds = remember { mutableStateMapOf<String, Boolean>() }
    var showHistoricalConfirmDialog by remember { mutableStateOf(false) }

    LaunchedEffect(versions) {
        val validIds = versions.mapTo(HashSet()) { it.versionId }
        selectedIds.keys.retainAll(validIds)
        if (selectedIds.isEmpty() && versions.isNotEmpty()) {
            selectedIds[versions.first().versionId] = true
        }
    }

    val chosenVersions = versions.filter { selectedIds[it.versionId] == true }
    val selectedCount = chosenVersions.size
    val latestId = versions.firstOrNull()?.versionId
    val includesHistorical = chosenVersions.any { it.versionId != latestId }

    BackHandler(enabled = !isLoading, onBack = onBack)
    HardenSensitiveWindow()

    Scaffold(
        containerColor = colors.background,
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = "云端历史版本恢复",
                            style = MaterialTheme.typography.titleLarge
                        )
                        Text(
                            text = "云端共 $totalVersionsOnServer / $maxVersionsLimit 个快照，当前展示 ${versions.size} 条",
                            style = MonospaceTabularStyle.copy(
                                fontSize = MaterialTheme.typography.labelSmall.fontSize
                            ),
                            color = colors.textMuted
                        )
                    }
                },
                navigationIcon = {
                    IconButton(onClick = onBack, enabled = !isLoading) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                            contentDescription = "返回"
                        )
                    }
                },
                actions = {
                    IconButton(onClick = onRefresh, enabled = !isLoading) {
                        Icon(
                            imageVector = Icons.Rounded.Refresh,
                            contentDescription = "刷新版本列表"
                        )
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
            Surface(
                color = colors.surfaceContainerLow,
                tonalElevation = 2.dp
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = if (selectedCount > 0) "已选 $selectedCount 个版本" else "请勾选需要恢复的版本",
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.textSecondary,
                        modifier = Modifier.weight(1f)
                    )
                    Button(
                        enabled = !isLoading && selectedCount > 0,
                        onClick = {
                            if (includesHistorical) {
                                showHistoricalConfirmDialog = true
                            } else {
                                onConfirmRestore(chosenVersions, false)
                            }
                        }
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.CloudDownload,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text(if (includesHistorical) "授权回滚并恢复" else "拉取并合并")
                    }
                }
            }
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            if (isLoading) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }

            if (statusMessage.isNotBlank()) {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = colors.surfaceContainer,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = statusMessage,
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.textSecondary,
                        modifier = Modifier.padding(12.dp)
                    )
                }
            }

            if (includesHistorical) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = colors.warningContainer,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(12.dp),
                        verticalAlignment = Alignment.Top,
                        horizontalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.Warning,
                            contentDescription = null,
                            tint = colors.onWarningContainer,
                            modifier = Modifier.size(20.dp)
                        )
                        Text(
                            text = "已选择历史旧版本：继续恢复将显式授权合规回滚（allowHistoricalRestore = true），并同步更新本地防回滚水位线。",
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.onWarningContainer
                        )
                    }
                }
            }

            if (!isLoading && versions.isEmpty()) {
                EmptyVaultPlaceholder(
                    icon = Icons.Rounded.History,
                    title = "云端暂无历史版本",
                    description = "当前同步空间尚未上传过快照，请先在同步中心执行一次云端同步。",
                    primaryActionLabel = "重新获取",
                    onPrimaryAction = onRefresh,
                    scrollable = false
                )
            } else if (versions.isNotEmpty()) {
                if (onCompare != null) {
                    TextButton(
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !isLoading && selectedCount == 1,
                        onClick = { onCompare(chosenVersions.single(), includesHistorical) }
                    ) {
                        Text(if (selectedCount == 1) "对比差异" else "选择一个版本以对比差异")
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    val allSelected = versions.all { selectedIds[it.versionId] == true }
                    TextButton(
                        onClick = {
                            versions.forEach { selectedIds[it.versionId] = !allSelected }
                        }
                    ) {
                        Text(if (allSelected) "取消全选" else "全选全部版本")
                    }
                    TextButton(
                        onClick = {
                            versions.forEachIndexed { idx, meta ->
                                selectedIds[meta.versionId] = idx == 0
                            }
                        }
                    ) {
                        Text("仅选最新")
                    }
                }

                versions.forEachIndexed { index, meta ->
                    val checked = selectedIds[meta.versionId] == true
                    val isLatest = index == 0
                    val displayTime = if (meta.clientTime > 0L) meta.clientTime else meta.serverTime
                    Surface(
                        shape = RoundedCornerShape(18.dp),
                        color = if (checked) colors.primaryContainer.copy(alpha = 0.45f) else colors.surfaceContainerLow,
                        border = BorderStroke(
                            width = 1.dp,
                            color = if (checked) colors.primary else colors.outlineVariant
                        ),
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable(enabled = !isLoading) {
                                selectedIds[meta.versionId] = !checked
                            }
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 12.dp, vertical = 10.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Checkbox(
                                checked = checked,
                                enabled = !isLoading,
                                onCheckedChange = { selectedIds[meta.versionId] = it }
                            )
                            Column(
                                modifier = Modifier.weight(1f),
                                verticalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Text(
                                        text = VaultFormatters.formatTimestamp(displayTime),
                                        style = MonospaceTabularStyle.copy(
                                            fontSize = MaterialTheme.typography.titleSmall.fontSize
                                        ),
                                        color = colors.textPrimary
                                    )
                                    if (isLatest) {
                                        SecurityStatusBadge(
                                            label = "最新版本",
                                            tone = BadgeTone.SUCCESS
                                        )
                                    }
                                }
                                Row(
                                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                                    verticalAlignment = Alignment.CenterVertically
                                ) {
                                    Text(
                                        text = meta.versionId,
                                        style = MonospaceTabularStyle.copy(
                                            fontSize = MaterialTheme.typography.bodySmall.fontSize
                                        ),
                                        color = colors.textMuted
                                    )
                                    Text(
                                        text = VaultFormatters.formatByteSize(meta.sizeBytes),
                                        style = MonospaceTabularStyle.copy(
                                            fontSize = MaterialTheme.typography.bodySmall.fontSize
                                        ),
                                        color = colors.primary
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (showHistoricalConfirmDialog) {
        AlertDialog(
            onDismissRequest = { showHistoricalConfirmDialog = false },
            containerColor = colors.surface,
            title = {
                HardenSensitiveWindow()
                Text("授权恢复历史旧版本？")
            },
            text = {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState()),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Text(
                        text = "您选择了包含历史旧快照的 ${chosenVersions.size} 个版本进行拉取合并。",
                        style = MaterialTheme.typography.bodyMedium,
                        color = colors.textPrimary
                    )
                    Text(
                        text = "系统将启用合规历史回滚（allowHistoricalRestore = true），建议确认当前本地未保存的变更已备份。",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.textSecondary
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        showHistoricalConfirmDialog = false
                        onConfirmRestore(chosenVersions, true)
                    }
                ) {
                    Text("确认授权并恢复")
                }
            },
            dismissButton = {
                TextButton(onClick = { showHistoricalConfirmDialog = false }) {
                    Text("取消")
                }
            }
        )
    }
}
