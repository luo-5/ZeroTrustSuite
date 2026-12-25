package net.zerotrust.ui.security

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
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
import androidx.compose.material.icons.automirrored.rounded.MenuBook
import androidx.compose.material.icons.rounded.BrightnessAuto
import androidx.compose.material.icons.rounded.DarkMode
import androidx.compose.material.icons.rounded.LightMode
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Timer
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import net.zerotrust.crypto.LockTimeoutOption
import net.zerotrust.ui.components.SectionCard
import net.zerotrust.ui.theme.LocalZeroTrustColors
import net.zerotrust.ui.theme.ZeroTrustThemeMode

@Composable
internal fun ThemeModeSelectorCard(
    themeMode: ZeroTrustThemeMode,
    onThemeModeChange: (ZeroTrustThemeMode) -> Unit
) {
    val colors = LocalZeroTrustColors.current
    SectionCard(
        title = "外观主题模式",
        subtitle = "统一控制明暗与暖阳护眼配色，支持跟随系统",
        icon = Icons.Rounded.Palette
    ) {
        val orderedModes = listOf(
            ZeroTrustThemeMode.SYSTEM,
            ZeroTrustThemeMode.LIGHT,
            ZeroTrustThemeMode.PAPER,
            ZeroTrustThemeMode.DARK
        )
        orderedModes.chunked(2).forEach { rowModes ->
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                rowModes.forEach { mode ->
                    val selected = themeMode == mode
                    val icon = when (mode) {
                        ZeroTrustThemeMode.SYSTEM -> Icons.Rounded.BrightnessAuto
                        ZeroTrustThemeMode.LIGHT -> Icons.Rounded.LightMode
                        ZeroTrustThemeMode.PAPER -> Icons.AutoMirrored.Rounded.MenuBook
                        ZeroTrustThemeMode.DARK -> Icons.Rounded.DarkMode
                    }
                    Surface(
                        shape = RoundedCornerShape(16.dp),
                        color = if (selected) colors.primaryContainer else colors.surfaceContainer,
                        border = BorderStroke(1.dp, if (selected) colors.primary else colors.outlineVariant),
                        modifier = Modifier
                            .weight(1f)
                            .clickable { onThemeModeChange(mode) }
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Icon(
                                imageVector = icon,
                                contentDescription = null,
                                tint = if (selected) colors.onPrimaryContainer else colors.textSecondary,
                                modifier = Modifier.size(18.dp)
                            )
                            Text(
                                text = mode.label,
                                style = MaterialTheme.typography.labelLarge,
                                color = if (selected) colors.onPrimaryContainer else colors.textPrimary
                            )
                        }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun LockAndStrongBiometricCard(
    startupLockEnabled: Boolean,
    lockTimeoutOption: LockTimeoutOption,
    strongBiometricEnabled: Boolean,
    canUseStrongBio: Boolean,
    strongBioAvailableForConfig: Boolean,
    onToggleStartupLock: (Boolean) -> Unit,
    onLockNow: () -> Unit,
    onLockTimeoutChange: (LockTimeoutOption) -> Unit,
    onToggleStrongBiometric: (Boolean) -> Unit
) {
    val colors = LocalZeroTrustColors.current
    SectionCard(
        title = "应用访问锁与强生物识别",
        subtitle = "基于单调时钟防篡改超时锁定，支持硬件密钥绑定的防 Hook 模式",
        icon = Icons.Rounded.Shield
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "启用启动与后台锁",
                    style = MaterialTheme.typography.titleSmall,
                    color = colors.textPrimary
                )
                Text(
                    text = if (strongBiometricEnabled) {
                        "强生物识别开启期间强制保持启动锁激活"
                    } else {
                        "关闭启动锁需通过生物识别或 PIN 二次鉴权"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = if (strongBiometricEnabled) colors.warning else colors.textSecondary
                )
            }
            Switch(
                checked = startupLockEnabled,
                onCheckedChange = onToggleStartupLock
            )
        }

        Button(
            onClick = onLockNow,
            modifier = Modifier.fillMaxWidth()
        ) {
            Icon(
                imageVector = Icons.Rounded.Lock,
                contentDescription = null,
                modifier = Modifier.size(18.dp)
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text("立即锁定应用")
        }

        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Icon(
                imageVector = Icons.Rounded.Timer,
                contentDescription = null,
                tint = colors.textSecondary,
                modifier = Modifier.size(16.dp)
            )
            Text(
                text = "后台自动锁定超时",
                style = MaterialTheme.typography.titleSmall,
                color = colors.textPrimary
            )
        }

        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            LockTimeoutOption.entries.forEach { option ->
                FilterChip(
                    selected = lockTimeoutOption == option,
                    onClick = { onLockTimeoutChange(option) },
                    label = {
                        Text(
                            if (option == LockTimeoutOption.IMMEDIATE) "0s 切后台即锁" else option.label
                        )
                    }
                )
            }
        }

        Surface(
            shape = RoundedCornerShape(16.dp),
            color = colors.surfaceContainer,
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(12.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "强生物识别硬件密钥绑定（CryptoObject 防 Hook 模式）",
                            style = MaterialTheme.typography.titleSmall,
                            color = colors.textPrimary
                        )
                        Text(
                            text = if (canUseStrongBio) {
                                "每次解锁必须经过硬件级 BIOMETRIC_STRONG 认证解密"
                            } else {
                                "当前设备未配置强生物识别（需强指纹或 3D 面容）"
                            },
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.textSecondary
                        )
                    }
                    Switch(
                        checked = strongBiometricEnabled,
                        enabled = canUseStrongBio && strongBioAvailableForConfig,
                        onCheckedChange = onToggleStrongBiometric
                    )
                }
                Text(
                    text = "重要提示：一旦在系统设置中录入新指纹、删除或重置生物识别凭据，Android Keystore 会永久使硬件绑定密钥失效，届时需通过同步密钥或本地 .ztbak 备份恢复数据。",
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.warning
                )
            }
        }
    }
}
