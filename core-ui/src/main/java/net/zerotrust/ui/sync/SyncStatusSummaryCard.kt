package net.zerotrust.ui.sync

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.CloudDone
import androidx.compose.material.icons.rounded.CloudSync
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.History
import androidx.compose.material.icons.rounded.Restore
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import net.zerotrust.ui.components.BadgeTone
import net.zerotrust.ui.components.SectionCard
import net.zerotrust.ui.components.SecurityStatusBadge
import net.zerotrust.ui.components.VaultFormatters
import net.zerotrust.ui.theme.LocalZeroTrustColors
import net.zerotrust.ui.theme.MonospaceTabularStyle

data class SyncStatusSummary(
    val serverUrl: String,
    val defaultServerUrl: String,
    val itemCount: Int,
    val itemUnitLabel: String = "条记录",
    val lastSyncTimeMs: Long = 0L,
    val highWaterSeq: Long = 0L,
    val canUndoLastSync: Boolean = false,
    val isSyncing: Boolean = false,
    val hasRelayAdmissionKey: Boolean = false,
    val statusMessage: String? = null,
    val isStatusError: Boolean = false
)

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun SyncStatusSummaryCard(
    summary: SyncStatusSummary,
    onSyncNow: () -> Unit,
    onOpenVersionHistory: () -> Unit,
    onRequestUndoLastSync: () -> Unit
) {
    val colors = LocalZeroTrustColors.current

    SectionCard(
        title = "端到端盲中继同步",
        subtitle = "本地 Argon2id + AEAD 加密后再上传，中继节点无法读取明文",
        icon = Icons.Rounded.CloudDone,
        headerTrailing = {
            SecurityStatusBadge(
                label = "${summary.itemCount} ${summary.itemUnitLabel}",
                tone = BadgeTone.INFO,
                useMonospace = true
            )
        }
    ) {
        Surface(
            shape = RoundedCornerShape(14.dp),
            color = colors.surfaceContainer,
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Text(
                    text = "当前中继节点",
                    style = MaterialTheme.typography.labelMedium,
                    color = colors.textMuted
                )
                Text(
                    text = summary.serverUrl,
                    style = MonospaceTabularStyle.copy(
                        fontSize = MaterialTheme.typography.bodySmall.fontSize
                    ),
                    color = colors.primary
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    SecurityStatusBadge(
                        label = "最近同步: ${VaultFormatters.formatTimestamp(summary.lastSyncTimeMs)}",
                        tone = BadgeTone.INFO,
                        useMonospace = true
                    )
                    if (summary.highWaterSeq > 0L) {
                        SecurityStatusBadge(
                            label = "防回滚水位 #${summary.highWaterSeq}",
                            tone = BadgeTone.SUCCESS,
                            useMonospace = true
                        )
                    }
                }
            }
        }

        if (summary.isSyncing) {
            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
        }

        if (!summary.statusMessage.isNullOrBlank()) {
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = if (summary.isStatusError) colors.dangerContainer else colors.successContainer,
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        imageVector = if (summary.isStatusError) {
                            Icons.Rounded.ErrorOutline
                        } else {
                            Icons.Rounded.CheckCircle
                        },
                        contentDescription = null,
                        tint = if (summary.isStatusError) {
                            colors.onDangerContainer
                        } else {
                            colors.onSuccessContainer
                        },
                        modifier = Modifier.size(18.dp)
                    )
                    Text(
                        text = summary.statusMessage,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (summary.isStatusError) {
                            colors.onDangerContainer
                        } else {
                            colors.onSuccessContainer
                        }
                    )
                }
            }
        }

        Button(
            onClick = onSyncNow,
            enabled = !summary.isSyncing,
            modifier = Modifier.fillMaxWidth()
        ) {
            Icon(
                imageVector = Icons.Rounded.CloudSync,
                contentDescription = null,
                modifier = Modifier.size(18.dp)
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(if (summary.isSyncing) "正在加密同步..." else "立即云端同步")
        }

        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            FilledTonalButton(
                onClick = onOpenVersionHistory,
                enabled = !summary.isSyncing,
                modifier = Modifier.weight(1f)
            ) {
                Icon(
                    imageVector = Icons.Rounded.History,
                    contentDescription = null,
                    modifier = Modifier.size(18.dp)
                )
                Spacer(modifier = Modifier.width(6.dp))
                Text("云端历史版本恢复")
            }

            if (summary.canUndoLastSync) {
                OutlinedButton(
                    onClick = onRequestUndoLastSync,
                    enabled = !summary.isSyncing,
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Restore,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text("撤销上次同步/合并")
                }
            }
        }
    }
}
