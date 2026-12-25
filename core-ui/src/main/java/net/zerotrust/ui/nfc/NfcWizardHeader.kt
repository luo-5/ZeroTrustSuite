package net.zerotrust.ui.nfc

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import net.zerotrust.ui.theme.LocalZeroTrustColors
import net.zerotrust.ui.theme.MonospaceTabularStyle

@Composable
fun NfcWizardStepIndicator(
    currentStep: NfcWizardStep,
    modifier: Modifier = Modifier
) {
    val colors = LocalZeroTrustColors.current
    Row(
        modifier = modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        NfcWizardStep.entries.forEach { step ->
            val isActive = step == currentStep
            val isCompleted = step.stepNumber < currentStep.stepNumber
            Surface(
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(14.dp),
                color = when {
                    isActive -> colors.primaryContainer
                    isCompleted -> colors.successContainer
                    else -> colors.surfaceContainerLow
                }
            ) {
                Column(
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 8.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Surface(
                        shape = CircleShape,
                        color = when {
                            isActive -> colors.primary
                            isCompleted -> colors.success
                            else -> colors.outlineVariant
                        },
                        modifier = Modifier.size(22.dp)
                    ) {
                        Box(contentAlignment = Alignment.Center) {
                            if (isCompleted) {
                                Icon(
                                    imageVector = Icons.Rounded.Check,
                                    contentDescription = null,
                                    tint = colors.onPrimary,
                                    modifier = Modifier.size(14.dp)
                                )
                            } else {
                                Text(
                                    text = step.stepNumber.toString(),
                                    style = MonospaceTabularStyle.copy(
                                        fontSize = MaterialTheme.typography.labelSmall.fontSize
                                    ),
                                    color = if (isActive) colors.onPrimary else colors.textPrimary
                                )
                            }
                        }
                    }
                    Text(
                        text = step.title,
                        style = MaterialTheme.typography.labelSmall,
                        color = when {
                            isActive -> colors.onPrimaryContainer
                            isCompleted -> colors.onSuccessContainer
                            else -> colors.textSecondary
                        }
                    )
                }
            }
        }
    }
}

@Composable
fun NfcHardwareBanner(
    nfcSupported: Boolean,
    nfcEnabled: Boolean,
    onOpenNfcSettings: () -> Unit,
    onRefreshStatus: () -> Unit
) {
    val colors = LocalZeroTrustColors.current
    if (!nfcSupported) {
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = colors.dangerContainer,
            modifier = Modifier.fillMaxWidth()
        ) {
            Row(
                modifier = Modifier.padding(14.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Icon(
                    imageVector = Icons.Rounded.ErrorOutline,
                    contentDescription = null,
                    tint = colors.onDangerContainer
                )
                Text(
                    text = "当前设备不包含 NFC 硬件，无法贴卡读写（仍可预览容量与参数）。",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.onDangerContainer
                )
            }
        }
    } else if (!nfcEnabled) {
        Surface(
            shape = RoundedCornerShape(16.dp),
            color = colors.warningContainer,
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Warning,
                        contentDescription = null,
                        tint = colors.onWarningContainer
                    )
                    Text(
                        text = "系统 NFC 功能未开启，请先前往系统设置启用 NFC，返回本页后会自动刷新。",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.onWarningContainer
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.End)
                ) {
                    TextButton(onClick = onRefreshStatus) {
                        Text("立即检测")
                    }
                    OutlinedButton(onClick = onOpenNfcSettings) {
                        Text("去系统开启 NFC")
                    }
                }
            }
        }
    }
}
