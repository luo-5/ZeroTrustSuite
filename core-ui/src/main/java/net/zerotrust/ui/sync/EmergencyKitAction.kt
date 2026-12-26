package net.zerotrust.ui.sync

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.PictureAsPdf
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import net.zerotrust.ui.components.HardenSensitiveWindow
import net.zerotrust.ui.security.ReAuthAction

@Composable
internal fun EmergencyKitAction(
    exporter: EmergencyKitExport,
    enabled: Boolean,
    hasAdmission: Boolean,
    requireReAuth: (ReAuthAction, () -> Unit) -> Unit
) {
    val status by exporter.status.collectAsState()
    var warning by remember { mutableStateOf(false) }
    var failedToLaunch by remember { mutableStateOf(false) }
    val destination = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/pdf"), exporter::selected
    )

    OutlinedButton(
        modifier = Modifier.fillMaxWidth(),
        onClick = { failedToLaunch = false; warning = true },
        enabled = enabled && !status.busy
    ) {
        Icon(Icons.Rounded.PictureAsPdf, null, Modifier.size(18.dp))
        Spacer(Modifier.width(8.dp))
        Text(if (status.busy) "正在导出恢复单…" else "导出纸质应急恢复单 (PDF)")
    }
    val message = if (failedToLaunch) "未找到可用的文件选择器" else status.message
    if (message != null) Text(message, style = MaterialTheme.typography.bodySmall)

    if (warning) {
        var include by remember { mutableStateOf(false) }
        AlertDialog(
            onDismissRequest = { warning = false },
            title = {
                HardenSensitiveWindow()
                Text("仅保存到可信的离线位置")
            },
            text = {
                androidx.compose.foundation.layout.Column {
                    Text(
                        "PDF 未加密，含完整同步密钥和可直接扫描的二维码。持有人可解密备份。" +
                            "请勿选择云盘、共享设备或公共打印机。打印后锁入保险箱，删除电子副本。" +
                            "选择文件期间若金库锁定，导出将取消。"
                    )
                    if (hasAdmission) {
                        Row(
                            Modifier.fillMaxWidth().toggleable(include, role = Role.Checkbox) { include = it },
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Checkbox(checked = include, onCheckedChange = null)
                            Spacer(Modifier.width(10.dp))
                            Text("同时打印当前节点的准入密钥")
                        }
                    }
                }
            },
            confirmButton = {
                Button(onClick = {
                    warning = false
                    val requested = include && hasAdmission
                    val ticket = exporter.generation
                    requireReAuth(ReAuthAction.EXPORT_EMERGENCY_KIT) {
                        exporter.authorize(ticket, requested)?.let { filename ->
                            try {
                                destination.launch(filename)
                            } catch (_: Exception) {
                                exporter.clear()
                                failedToLaunch = true
                            }
                        }
                    }
                }) { Text("验证并选择位置") }
            },
            dismissButton = { TextButton(onClick = { warning = false }) { Text("取消") } }
        )
    }
}
