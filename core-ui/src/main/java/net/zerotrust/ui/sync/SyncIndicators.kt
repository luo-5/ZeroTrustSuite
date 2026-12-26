package net.zerotrust.ui.sync

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Sync
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.unit.dp
import net.zerotrust.sync.AutoSyncPolicy
import net.zerotrust.sync.AutoSyncStatus
import net.zerotrust.ui.components.SectionCard
import net.zerotrust.ui.security.ReAuthAction
import net.zerotrust.ui.theme.LocalZeroTrustColors

internal enum class SyncIndicator(val label: String) {
    SYNCING("正在同步"), ERROR("同步需要处理"), PENDING("有待上传的更改"), NONE("没有待上传的更改")
}

internal fun syncIndicator(status: AutoSyncStatus, syncing: Boolean): SyncIndicator = when {
    syncing -> SyncIndicator.SYNCING
    status.lastAutoSyncError != null -> SyncIndicator.ERROR
    status.hasPendingLocalChanges -> SyncIndicator.PENDING
    else -> SyncIndicator.NONE
}

@Composable
fun SyncHubBadge(status: AutoSyncStatus, syncing: Boolean, icon: @Composable () -> Unit) {
    val colors = LocalZeroTrustColors.current
    val indicator = syncIndicator(status, syncing)
    BadgedBox(
        modifier = Modifier.semantics { stateDescription = indicator.label },
        badge = {
            when (indicator) {
                SyncIndicator.SYNCING -> CircularProgressIndicator(Modifier.size(10.dp), colors.primary, 1.5.dp)
                SyncIndicator.ERROR -> Badge(containerColor = colors.danger)
                SyncIndicator.PENDING -> Badge(containerColor = Color(0xFFE29C25))
                SyncIndicator.NONE -> Unit
            }
        }
    ) { icon() }
}

@Composable
internal fun AutoSyncPolicySection(
    status: AutoSyncStatus,
    syncing: Boolean,
    change: (AutoSyncPolicy) -> Unit,
    authorize: (ReAuthAction, () -> Unit) -> Unit
) {
    val colors = LocalZeroTrustColors.current
    SectionCard(
        title = "自动同步",
        subtitle = "仅在前台解锁期间，最后一次修改保存约 15 秒后拉取、合并并上传。",
        icon = Icons.Rounded.Sync
    ) {
        Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            for (option in AutoSyncPolicy.entries) {
                val label = when (option) {
                    AutoSyncPolicy.OFF -> "手动"
                    AutoSyncPolicy.WIFI_ONLY -> "Wi-Fi 或不限流量"
                    AutoSyncPolicy.ANY_NETWORK -> "任何网络"
                }
                FilterChip(
                    selected = option == status.policy,
                    enabled = !syncing || option == AutoSyncPolicy.OFF,
                    onClick = {
                        if (option != status.policy) {
                            if (option == AutoSyncPolicy.OFF) change(option)
                            else authorize(ReAuthAction.ENABLE_AUTO_SYNC) { change(option) }
                        }
                    },
                    label = { Text(label) }
                )
            }
        }
        val text = status.lastAutoSyncError ?: when {
            !status.hasPendingLocalChanges -> "没有待上传的更改"
            status.policy == AutoSyncPolicy.OFF -> "有待上传的更改，请手动同步。"
            else -> "有待上传的更改，等待同步。"
        }
        Text(
            text, style = MaterialTheme.typography.bodySmall,
            color = if (status.lastAutoSyncError != null) colors.danger else colors.textSecondary
        )
    }
}
