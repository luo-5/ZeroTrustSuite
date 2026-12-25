package net.zerotrust.authenticator.ui.sheets

import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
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
import androidx.compose.material.icons.automirrored.rounded.NavigateBefore
import androidx.compose.material.icons.automirrored.rounded.NavigateNext
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import net.zerotrust.authenticator.GoogleMigrationParser
import net.zerotrust.authenticator.TotpAccount
import net.zerotrust.authenticator.domain.QrBitmapCodec
import net.zerotrust.crypto.SecureClipboard
import net.zerotrust.ui.components.HardenSensitiveWindow
import net.zerotrust.ui.theme.LocalZeroTrustColors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SingleQrExportSheet(
    account: TotpAccount,
    onCopiedMessage: (String) -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val colors = LocalZeroTrustColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val otpUri = remember(account) { account.toOtpAuthUri() }
    var activeRawBitmap by remember { mutableStateOf<android.graphics.Bitmap?>(null) }
    val qrImageBitmap by produceState<ImageBitmap?>(initialValue = null, otpUri) {
        val raw = withContext(Dispatchers.Default) {
            QrBitmapCodec.renderQrCodeBitmap(otpUri, 440)
        }
        activeRawBitmap?.let { prev -> if (prev != raw && !prev.isRecycled) prev.recycle() }
        activeRawBitmap = raw
        value = raw?.asImageBitmap()
    }
    DisposableEffect(Unit) {
        onDispose {
            activeRawBitmap?.let { if (!it.isRecycled) it.recycle() }
            activeRawBitmap = null
        }
    }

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
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = "${account.issuer.ifBlank { account.name }} 迁移二维码",
                style = MaterialTheme.typography.titleLarge,
                color = colors.textPrimary
            )
            Text(
                text = "请确认周围环境安全后再展示或扫描此 otpauth:// 二维码",
                style = MaterialTheme.typography.bodySmall,
                color = colors.textSecondary
            )

            Surface(
                shape = RoundedCornerShape(16.dp),
                color = Color.White,
                modifier = Modifier.size(220.dp)
            ) {
                val bmp = qrImageBitmap
                if (bmp != null) {
                    Image(
                        bitmap = bmp,
                        contentDescription = "账号迁移二维码",
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(10.dp)
                    )
                } else {
                    Box(contentAlignment = Alignment.Center, modifier = Modifier.fillMaxSize()) {
                        CircularProgressIndicator(modifier = Modifier.size(28.dp), color = Color.Black, strokeWidth = 2.dp)
                    }
                }
            }

            OutlinedButton(
                onClick = {
                    SecureClipboard.copySensitiveText(context, "OtpAuthUri", otpUri, 30)
                    onCopiedMessage("已复制迁移链接（30秒后自动清除）")
                },
                modifier = Modifier.fillMaxWidth()
            ) {
                Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.width(8.dp))
                Text("复制迁移链接（30秒自动清除）")
            }

            Button(
                onClick = onDismiss,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("完成")
            }
            Spacer(modifier = Modifier.height(8.dp))
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MigrationQrExportSheet(
    accounts: List<TotpAccount>,
    onCopiedMessage: (String) -> Unit,
    onDismiss: () -> Unit
) {
    val context = LocalContext.current
    val colors = LocalZeroTrustColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val migrationUris = remember(accounts) {
        GoogleMigrationParser.encodeMigrationUris(accounts, maxPerBatch = 8)
    }
    var currentPage by remember { mutableIntStateOf(0) }
    val currentUri = migrationUris.getOrNull(currentPage) ?: ""
    var activeRawBitmap by remember { mutableStateOf<android.graphics.Bitmap?>(null) }
    val qrImageBitmap by produceState<ImageBitmap?>(initialValue = null, currentUri) {
        val raw = if (currentUri.isNotEmpty()) {
            withContext(Dispatchers.Default) {
                QrBitmapCodec.renderQrCodeBitmap(currentUri, 440)
            }
        } else null
        activeRawBitmap?.let { prev -> if (prev != raw && !prev.isRecycled) prev.recycle() }
        activeRawBitmap = raw
        value = raw?.asImageBitmap()
    }
    DisposableEffect(Unit) {
        onDispose {
            activeRawBitmap?.let { if (!it.isRecycled) it.recycle() }
            activeRawBitmap = null
        }
    }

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
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = "批量导出迁移二维码",
                style = MaterialTheme.typography.titleLarge,
                color = colors.textPrimary
            )
            Text(
                text = "兼容 ZeroTrust 与 Google Authenticator（共 ${accounts.size} 个账号，分 ${migrationUris.size} 张）",
                style = MaterialTheme.typography.bodySmall,
                color = colors.textSecondary
            )

            Surface(
                shape = RoundedCornerShape(16.dp),
                color = Color.White,
                modifier = Modifier.size(228.dp)
            ) {
                val bmp = qrImageBitmap
                if (bmp != null) {
                    Image(
                        bitmap = bmp,
                        contentDescription = "批量迁移二维码",
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(10.dp)
                    )
                } else {
                    Box(contentAlignment = Alignment.Center, modifier = Modifier.fillMaxSize()) {
                        CircularProgressIndicator(modifier = Modifier.size(28.dp), color = Color.Black, strokeWidth = 2.dp)
                    }
                }
            }

            if (migrationUris.size > 1) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    OutlinedButton(
                        onClick = { if (currentPage > 0) currentPage-- },
                        enabled = currentPage > 0
                    ) {
                        Icon(Icons.AutoMirrored.Rounded.NavigateBefore, contentDescription = null)
                        Text("上一张")
                    }
                    Text(
                        text = "${currentPage + 1} / ${migrationUris.size}",
                        style = MaterialTheme.typography.titleSmall,
                        color = colors.primary
                    )
                    OutlinedButton(
                        onClick = { if (currentPage < migrationUris.lastIndex) currentPage++ },
                        enabled = currentPage < migrationUris.lastIndex
                    ) {
                        Text("下一张")
                        Icon(Icons.AutoMirrored.Rounded.NavigateNext, contentDescription = null)
                    }
                }
            }

            if (currentUri.isNotEmpty()) {
                OutlinedButton(
                    onClick = {
                        SecureClipboard.copySensitiveText(context, "OtpMigrationUri", currentUri, 30)
                        onCopiedMessage("已复制当前页批量迁移链接（30秒后自动清除）")
                    },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Rounded.ContentCopy, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.width(8.dp))
                    Text("复制当前页迁移链接")
                }
            }

            Button(
                onClick = onDismiss,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("完成")
            }
            Spacer(modifier = Modifier.height(8.dp))
        }
    }
}
