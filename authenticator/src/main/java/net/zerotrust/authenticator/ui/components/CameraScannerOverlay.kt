package net.zerotrust.authenticator.ui.components

import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.camera.core.CameraControl
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.FlashlightOff
import androidx.compose.material.icons.rounded.FlashlightOn
import androidx.compose.material.icons.rounded.PhotoLibrary
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.GlobalHistogramBinarizer
import com.google.zxing.common.HybridBinarizer
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import net.zerotrust.ui.theme.LocalZeroTrustColors
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * CameraX 扫码预览取景覆层：
 * - `onQrScanned` 返回 true 表示成功识别并导入 2FA 码；返回 false 时展示明确错误并在 1.5s 冷却后自动重置继续扫码，绝不卡死。
 */
@Composable
fun CameraScannerOverlay(
    onQrScanned: (String) -> Boolean,
    onPickFromGallery: () -> Unit,
    onClose: () -> Unit
) {
    BackHandler(onBack = onClose)

    val colors = LocalZeroTrustColors.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val scope = rememberCoroutineScope()

    var isTorchOn by remember { mutableStateOf(false) }
    var invalidQrMessage by remember { mutableStateOf<String?>(null) }
    var cameraControl by remember { mutableStateOf<CameraControl?>(null) }
    var cameraProviderRef by remember { mutableStateOf<ProcessCameraProvider?>(null) }
    val executor = remember { Executors.newSingleThreadExecutor() }
    val isHandled = remember { AtomicBoolean(false) }

    DisposableEffect(Unit) {
        onDispose {
            try {
                cameraProviderRef?.unbindAll()
            } catch (_: Exception) {
            }
            executor.shutdown()
        }
    }

    Box(modifier = Modifier.fillMaxSize()) {
        AndroidView(
            modifier = Modifier.fillMaxSize(),
            factory = { ctx ->
                val previewView = PreviewView(ctx)
                val cameraProviderFuture = ProcessCameraProvider.getInstance(ctx)

                cameraProviderFuture.addListener({
                    val cameraProvider = cameraProviderFuture.get()
                    cameraProviderRef = cameraProvider
                    val preview = Preview.Builder().build().also {
                        it.setSurfaceProvider(previewView.surfaceProvider)
                    }

                    val hints = mapOf(
                        DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
                        DecodeHintType.TRY_HARDER to java.lang.Boolean.TRUE,
                        DecodeHintType.CHARACTER_SET to "UTF-8"
                    )

                    val imageAnalyzer = ImageAnalysis.Builder()
                        .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                        .build()
                        .also { analysis ->
                            val reader = MultiFormatReader().apply { setHints(hints) }
                            var reusableData = ByteArray(0)
                            var reusableRowBuffer = ByteArray(0)
                            analysis.setAnalyzer(executor) { imageProxy ->
                                if (isHandled.get()) {
                                    imageProxy.close()
                                    return@setAnalyzer
                                }

                                try {
                                    val plane = imageProxy.planes[0]
                                    val buffer = plane.buffer
                                    val rowStride = plane.rowStride
                                    val pixelStride = plane.pixelStride
                                    val width = imageProxy.width
                                    val height = imageProxy.height

                                    val totalPixels = width * height
                                    if (reusableData.size < totalPixels) {
                                        reusableData = ByteArray(totalPixels)
                                    }
                                    if (rowStride == width && pixelStride == 1) {
                                        buffer.rewind()
                                        buffer.get(reusableData, 0, totalPixels)
                                    } else {
                                        if (reusableRowBuffer.size < rowStride) {
                                            reusableRowBuffer = ByteArray(rowStride)
                                        }
                                        buffer.rewind()
                                        for (y in 0 until height) {
                                            val bytesToRead = if (y == height - 1) {
                                                buffer.remaining().coerceAtMost(rowStride)
                                            } else {
                                                rowStride
                                            }
                                            buffer.get(reusableRowBuffer, 0, bytesToRead)
                                            if (pixelStride == 1) {
                                                System.arraycopy(reusableRowBuffer, 0, reusableData, y * width, width)
                                            } else {
                                                for (x in 0 until width) {
                                                    reusableData[y * width + x] = reusableRowBuffer[x * pixelStride]
                                                }
                                            }
                                        }
                                    }

                                    val source = PlanarYUVLuminanceSource(
                                        reusableData, width, height, 0, 0, width, height, false
                                    )

                                    var decodedResult: String? = null
                                    try {
                                        decodedResult = reader.decodeWithState(BinaryBitmap(HybridBinarizer(source))).text
                                    } catch (_: Exception) {
                                        try {
                                            decodedResult = reader.decodeWithState(BinaryBitmap(GlobalHistogramBinarizer(source))).text
                                        } catch (_: Exception) {
                                        }
                                    } finally {
                                        reader.reset()
                                    }

                                    if (decodedResult != null && isHandled.compareAndSet(false, true)) {
                                        previewView.post {
                                            val accepted = onQrScanned(decodedResult)
                                            if (!accepted) {
                                                invalidQrMessage = "未识别为有效的 otpauth:// 或迁移二维码，1.5 秒后继续扫描"
                                                scope.launch {
                                                    delay(1500L)
                                                    invalidQrMessage = null
                                                    isHandled.set(false)
                                                }
                                            }
                                        }
                                    }
                                } catch (_: Exception) {
                                } finally {
                                    imageProxy.close()
                                }
                            }
                        }

                    try {
                        cameraProvider.unbindAll()
                        val camera = cameraProvider.bindToLifecycle(
                            lifecycleOwner,
                            CameraSelector.DEFAULT_BACK_CAMERA,
                            preview,
                            imageAnalyzer
                        )
                        cameraControl = camera.cameraControl
                    } catch (e: Exception) {
                        Toast.makeText(ctx, "相机启动失败: ${e.message}", Toast.LENGTH_SHORT).show()
                        onClose()
                    }
                }, ContextCompat.getMainExecutor(ctx))

                previewView
            }
        )

        Box(
            modifier = Modifier
                .align(Alignment.Center)
                .size(260.dp)
                .border(2.dp, colors.primary, RoundedCornerShape(20.dp))
        )

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .statusBarsPadding()
                .padding(16.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            IconButton(
                onClick = onClose,
                colors = IconButtonDefaults.iconButtonColors(containerColor = Color(0x99000000))
            ) {
                Icon(Icons.Rounded.Close, contentDescription = "关闭扫码", tint = Color.White)
            }

            Text(
                text = "将 2FA 二维码对准取景框",
                style = MaterialTheme.typography.titleSmall,
                color = Color.White
            )

            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = onPickFromGallery,
                    colors = ButtonDefaults.buttonColors(containerColor = Color(0x99000000)),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.PhotoLibrary,
                        contentDescription = "相册",
                        tint = Color.White,
                        modifier = Modifier.size(18.dp)
                    )
                }

                IconButton(
                    onClick = {
                        isTorchOn = !isTorchOn
                        cameraControl?.enableTorch(isTorchOn)
                    },
                    colors = IconButtonDefaults.iconButtonColors(
                        containerColor = if (isTorchOn) colors.primary else Color(0x99000000)
                    )
                ) {
                    Icon(
                        imageVector = if (isTorchOn) Icons.Rounded.FlashlightOn else Icons.Rounded.FlashlightOff,
                        contentDescription = "手电筒",
                        tint = if (isTorchOn) colors.onPrimary else Color.White
                    )
                }
            }
        }

        if (!invalidQrMessage.isNullOrBlank()) {
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = colors.dangerContainer,
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .padding(horizontal = 20.dp, vertical = 40.dp)
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.ErrorOutline,
                        contentDescription = null,
                        tint = colors.onDangerContainer,
                        modifier = Modifier.size(20.dp)
                    )
                    Text(
                        text = invalidQrMessage!!,
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.onDangerContainer
                    )
                }
            }
        }
    }
}
