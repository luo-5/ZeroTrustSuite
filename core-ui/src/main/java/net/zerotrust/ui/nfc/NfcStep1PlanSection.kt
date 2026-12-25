package net.zerotrust.ui.nfc

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Nfc
import androidx.compose.material.icons.rounded.Restore
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import net.zerotrust.ui.components.SectionCard
import net.zerotrust.ui.theme.LocalZeroTrustColors

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun NfcStep1PlanSection(
    operation: NfcWizardOperation,
    selectedThreshold: Int,
    selectedTotalShares: Int,
    onSelectOperation: (NfcWizardOperation) -> Unit,
    onSelectThresholdAndTotal: (Int, Int) -> Unit
) {
    val colors = LocalZeroTrustColors.current

    SectionCard(
        title = "步骤 1：选择冷备方案",
        subtitle = "选择写入门限分片、贴卡恢复同步密钥或解除写保护",
        icon = Icons.Rounded.Nfc
    ) {
        NfcWizardOperation.entries.forEach { op ->
            val selected = operation == op
            val opIcon = when (op) {
                NfcWizardOperation.BACKUP_SHAMIR_KEY -> Icons.Rounded.Shield
                NfcWizardOperation.RESTORE_SHAMIR_KEY -> Icons.Rounded.Restore
                NfcWizardOperation.CLEAR_WRITE_PROTECTION -> Icons.Rounded.Lock
            }
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = if (selected) colors.primaryContainer.copy(alpha = 0.55f) else colors.surfaceContainer,
                border = BorderStroke(1.dp, if (selected) colors.primary else colors.outlineVariant),
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { onSelectOperation(op) }
            ) {
                Row(
                    modifier = Modifier.padding(14.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Icon(
                        imageVector = opIcon,
                        contentDescription = null,
                        tint = if (selected) colors.primary else colors.textSecondary
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = op.title,
                            style = MaterialTheme.typography.titleSmall,
                            color = colors.textPrimary
                        )
                        Text(
                            text = op.subtitle,
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.textSecondary
                        )
                    }
                }
            }
        }

        if (operation == NfcWizardOperation.BACKUP_SHAMIR_KEY) {
            Text(
                text = "Shamir 门限预设",
                style = MaterialTheme.typography.titleSmall,
                color = colors.textPrimary
            )
            FlowRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                ShamirPreset.entries.forEach { preset ->
                    FilterChip(
                        selected = selectedThreshold == preset.threshold && selectedTotalShares == preset.totalShares,
                        onClick = { onSelectThresholdAndTotal(preset.threshold, preset.totalShares) },
                        label = { Text(preset.label) }
                    )
                }
            }
            val activePreset = ShamirPreset.entries.firstOrNull {
                it.threshold == selectedThreshold && it.totalShares == selectedTotalShares
            }
            Text(
                text = activePreset?.description ?: "自定义门限：共 $selectedTotalShares 张分片卡，任意 $selectedThreshold 张恢复",
                style = MaterialTheme.typography.bodySmall,
                color = colors.textSecondary
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(
                    onClick = {
                        val nextTotal = (selectedTotalShares + 1).coerceAtMost(8)
                        onSelectThresholdAndTotal(selectedThreshold.coerceAtMost(nextTotal), nextTotal)
                    },
                    enabled = selectedTotalShares < 8,
                    modifier = Modifier.weight(1f)
                ) {
                    Text("增加总卡数 ($selectedTotalShares)")
                }
                OutlinedButton(
                    onClick = {
                        val nextK = if (selectedThreshold >= selectedTotalShares) 1 else selectedThreshold + 1
                        onSelectThresholdAndTotal(nextK, selectedTotalShares)
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Text("调整门限 k=$selectedThreshold")
                }
            }
        }
    }
}
