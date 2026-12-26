package net.zerotrust.notes.ui.editor

import android.graphics.Bitmap
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.rememberTransformableState
import androidx.compose.foundation.gestures.transformable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.AddPhotoAlternate
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.SecureFlagPolicy
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.zerotrust.notes.AttachmentImages
import net.zerotrust.notes.NoteAttachment
import net.zerotrust.notes.NotesVaultEncoding
import net.zerotrust.notes.SecureNote
import net.zerotrust.ui.components.HardenSensitiveWindow

@Composable
internal fun EditorAttachments(
    editor: NoteEditorState,
    checkBudget: suspend (SecureNote) -> Unit,
    onRemove: (String) -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val pictures = editor.attachments
    var busy by remember { mutableStateOf(false) }
    var removeId by remember { mutableStateOf<String?>(null) }
    var selectedId by remember { mutableStateOf<String?>(null) }
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.GetContent()) { uri ->
        if (uri == null || busy) return@rememberLauncherForActivityResult
        busy = true
        scope.launch {
            try {
                val image = AttachmentImages.import(context.contentResolver, uri)
                val current = editor.buildSnapshot()
                checkBudget(current.copy(attachments = current.attachments + image))
                editor.addImage(image)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                val message = when {
                    error.message == NotesVaultEncoding.LIMIT_MESSAGE -> NotesVaultEncoding.LIMIT_MESSAGE
                    error.message == "原图超过 16 MiB，请先缩小图片" -> error.message
                    else -> "无法添加图片，请检查文件格式或压缩到 512 KiB 以内"
                }
                Toast.makeText(context, message, Toast.LENGTH_LONG).show()
            } finally {
                busy = false
            }
        }
    }
    if (!editor.isPreviewMode) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            TextButton(
                enabled = !busy && pictures.size < NoteAttachment.MAX_COUNT,
                onClick = { picker.launch("image/*") }
            ) {
                if (busy) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
                else Icon(Icons.Rounded.AddPhotoAlternate, null, Modifier.size(20.dp))
                Spacer(Modifier.width(6.dp))
                Text(if (busy) "正在压缩" else "添加图片")
            }
            Text("${pictures.size} / 4", style = MaterialTheme.typography.labelMedium)
        }
    }
    if (pictures.isEmpty()) return
    LazyRow(
        Modifier.fillMaxWidth().padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        items(pictures, key = { it.id }) { image ->
            Box(Modifier.size(104.dp).clip(RoundedCornerShape(12.dp))) {
                AttachmentPreview(
                    image, full = false,
                    modifier = Modifier.fillMaxSize().clickable { selectedId = image.id }
                )
                if (!editor.isPreviewMode) {
                    Surface(
                        modifier = Modifier.align(Alignment.TopEnd).padding(4.dp),
                        color = MaterialTheme.colorScheme.surface.copy(alpha = 0.9f),
                        shape = RoundedCornerShape(16.dp)
                    ) {
                        IconButton(onClick = { removeId = image.id }, modifier = Modifier.size(32.dp)) {
                            Icon(Icons.Rounded.Close, "移除图片", Modifier.size(18.dp))
                        }
                    }
                }
            }
        }
    }
    removeId?.let { id ->
        AlertDialog(
            onDismissRequest = { removeId = null },
            title = {
                HardenSensitiveWindow()
                Text("移除这张图片？")
            },
            text = { Text("移除后将自动保存，无法通过编辑器撤销。") },
            confirmButton = {
                TextButton(onClick = { removeId = null; onRemove(id) }) { Text("验证并移除") }
            },
            dismissButton = { TextButton(onClick = { removeId = null }) { Text("取消") } }
        )
    }
    pictures.find { it.id == selectedId }?.let { image ->
        FullImage(image) { selectedId = null }
    }
}

@Composable
private fun AttachmentPreview(image: NoteAttachment, full: Boolean, modifier: Modifier) {
    var bitmap by remember(image.id, image.sha256, full) { mutableStateOf<Bitmap?>(null) }
    var failed by remember(image.id) { mutableStateOf(false) }
    LaunchedEffect(image.id, image.sha256, full) {
        var owned: Bitmap? = null
        try {
            // Assign within the worker so cancellation during dispatcher hand-off cannot lose ownership.
            withContext(Dispatchers.IO) { owned = AttachmentImages.preview(image, full) }
            bitmap = owned
            awaitCancellation()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            failed = true
        } finally {
            bitmap = null
            owned?.let(AttachmentImages::release)
        }
    }
    Box(modifier.background(Color.Black), contentAlignment = Alignment.Center) {
        val visible = bitmap
        if (visible != null) {
            Image(
                bitmap = visible.asImageBitmap(), contentDescription = "加密图片",
                contentScale = if (full) ContentScale.Fit else ContentScale.Crop,
                modifier = Modifier.fillMaxSize()
            )
        } else if (failed) Text("无法预览", color = Color.White)
        else CircularProgressIndicator(Modifier.size(24.dp), color = Color.White)
    }
}

@Composable
private fun FullImage(image: NoteAttachment, dismiss: () -> Unit) {
    Dialog(
        onDismissRequest = dismiss,
        properties = DialogProperties(usePlatformDefaultWidth = false, securePolicy = SecureFlagPolicy.SecureOn)
    ) {
        HardenSensitiveWindow()
        var scale by remember { mutableFloatStateOf(1f) }
        var offset by remember { mutableStateOf(Offset.Zero) }
        val gesture = rememberTransformableState { zoom, pan, _ ->
            scale = (scale * zoom).coerceIn(1f, 5f)
            offset = if (scale == 1f) Offset.Zero else offset + pan
        }
        Box(Modifier.fillMaxSize().background(Color.Black).safeDrawingPadding()) {
            AttachmentPreview(
                image, full = true,
                modifier = Modifier.fillMaxSize().transformable(gesture).graphicsLayer {
                    scaleX = scale
                    scaleY = scale
                    translationX = offset.x.coerceIn(-size.width * (scale - 1) / 2, size.width * (scale - 1) / 2)
                    translationY = offset.y.coerceIn(-size.height * (scale - 1) / 2, size.height * (scale - 1) / 2)
                }
            )
            IconButton(onClick = dismiss, modifier = Modifier.align(Alignment.TopEnd)) {
                Icon(Icons.Rounded.Close, "关闭图片", tint = Color.White)
            }
        }
    }
}
