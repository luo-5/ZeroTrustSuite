package net.zerotrust.authenticator.ui.sheets

import net.zerotrust.ui.components.HardenSensitiveWindow
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ArrowDownward
import androidx.compose.material.icons.rounded.ArrowUpward
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.Keyboard
import androidx.compose.material.icons.rounded.PhotoLibrary
import androidx.compose.material.icons.rounded.PushPin
import androidx.compose.material.icons.rounded.QrCode2
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.dp
import net.zerotrust.authenticator.TotpAccount
import net.zerotrust.ui.theme.LocalZeroTrustColors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AddMethodBottomSheet(
    onScanQr: () -> Unit,
    onPickGallery: () -> Unit,
    onManualInput: () -> Unit,
    onDismiss: () -> Unit
) {
    val colors = LocalZeroTrustColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = colors.surface
    ) {
        HardenSensitiveWindow()
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .imePadding()
                .padding(horizontal = 20.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text(
                text = "添加两步验证账号",
                style = MaterialTheme.typography.titleLarge,
                color = colors.textPrimary
            )
            AddOptionCard(
                icon = Icons.Rounded.QrCodeScanner,
                title = "扫描二维码添加",
                subtitle = "使用相机扫描服务商或 Google 迁移二维码",
                onClick = onScanQr
            )
            AddOptionCard(
                icon = Icons.Rounded.PhotoLibrary,
                title = "从相册图片识别二维码",
                subtitle = "从截屏或相册照片离线解码 otpauth:// 二维码",
                onClick = onPickGallery
            )
            AddOptionCard(
                icon = Icons.Rounded.Keyboard,
                title = "手动输入密钥",
                subtitle = "输入 Base32 密钥或完整 otpauth:// 链接",
                onClick = onManualInput
            )
            Spacer(modifier = Modifier.height(10.dp))
        }
    }
}

@Composable
private fun AddOptionCard(
    icon: ImageVector,
    title: String,
    subtitle: String,
    onClick: () -> Unit
) {
    val colors = LocalZeroTrustColors.current
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = colors.surfaceContainerLow,
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
    ) {
        Row(
            modifier = Modifier.padding(14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = colors.primaryContainer,
                modifier = Modifier.size(40.dp)
            ) {
                Icon(
                    imageVector = icon,
                    contentDescription = null,
                    tint = colors.onPrimaryContainer,
                    modifier = Modifier.padding(9.dp)
                )
            }
            Column(modifier = Modifier.weight(1f)) {
                Text(text = title, style = MaterialTheme.typography.titleSmall, color = colors.textPrimary)
                Text(text = subtitle, style = MaterialTheme.typography.bodySmall, color = colors.textSecondary)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AccountActionsBottomSheet(
    account: TotpAccount,
    canMoveUp: Boolean,
    canMoveDown: Boolean,
    onEdit: () -> Unit,
    onTogglePin: () -> Unit,
    onMoveUp: () -> Unit,
    onMoveDown: () -> Unit,
    onRequestExportQr: () -> Unit,
    onDeleteConfirmed: () -> Unit,
    onDismiss: () -> Unit
) {
    val colors = LocalZeroTrustColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var confirmDelete by remember { mutableStateOf(false) }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = colors.surface
    ) {
        HardenSensitiveWindow()
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .imePadding()
                .padding(horizontal = 20.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Text(
                text = account.issuer.ifBlank { account.name },
                style = MaterialTheme.typography.titleLarge,
                color = colors.textPrimary
            )
            Text(
                text = account.name.ifBlank { "默认账号" },
                style = MaterialTheme.typography.bodySmall,
                color = colors.textSecondary
            )
            HorizontalDivider(color = colors.outlineVariant)

            ActionRowItem(
                icon = Icons.Rounded.Edit,
                label = "编辑名称、服务商与参数",
                onClick = onEdit
            )
            ActionRowItem(
                icon = Icons.Rounded.PushPin,
                label = if (account.isPinned) "取消置顶" else "置顶账号",
                onClick = onTogglePin
            )
            if (canMoveUp) {
                ActionRowItem(
                    icon = Icons.Rounded.ArrowUpward,
                    label = "上移排序",
                    onClick = onMoveUp
                )
            }
            if (canMoveDown) {
                ActionRowItem(
                    icon = Icons.Rounded.ArrowDownward,
                    label = "下移排序",
                    onClick = onMoveDown
                )
            }
            ActionRowItem(
                icon = Icons.Rounded.QrCode2,
                label = "导出单卡二维码（需二次鉴权）",
                onClick = onRequestExportQr
            )

            HorizontalDivider(color = colors.outlineVariant)

            if (!confirmDelete) {
                ActionRowItem(
                    icon = Icons.Rounded.Delete,
                    label = "删除账号",
                    tint = colors.danger,
                    onClick = { confirmDelete = true }
                )
            } else {
                Surface(
                    shape = RoundedCornerShape(14.dp),
                    color = colors.dangerContainer,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text(
                            text = "确认删除此验证码？删除后将记录单向 SHA-256 墓碑，防止云同步时复活。",
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.onDangerContainer
                        )
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            OutlinedButton(
                                onClick = { confirmDelete = false },
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("取消")
                            }
                            Button(
                                onClick = onDeleteConfirmed,
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = colors.danger,
                                    contentColor = colors.onPrimary
                                ),
                                modifier = Modifier.weight(1f)
                            ) {
                                Text("确认删除")
                            }
                        }
                    }
                }
            }
            Spacer(modifier = Modifier.height(10.dp))
        }
    }
}

@Composable
private fun ActionRowItem(
    icon: ImageVector,
    label: String,
    tint: Color? = null,
    onClick: () -> Unit
) {
    val colors = LocalZeroTrustColors.current
    val resolvedTint = tint ?: colors.textPrimary
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = colors.surfaceContainerLow,
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = resolvedTint,
                modifier = Modifier.size(20.dp)
            )
            Spacer(modifier = Modifier.width(12.dp))
            Text(
                text = label,
                style = MaterialTheme.typography.bodyMedium,
                color = resolvedTint
            )
        }
    }
}
