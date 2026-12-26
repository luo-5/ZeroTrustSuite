package net.zerotrust.notes.ui.editor

import net.zerotrust.ui.components.HardenSensitiveWindow
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Label
import androidx.compose.material.icons.automirrored.rounded.Notes
import androidx.compose.material.icons.automirrored.rounded.Redo
import androidx.compose.material.icons.automirrored.rounded.Undo
import androidx.compose.material.icons.rounded.AddBox
import androidx.compose.material.icons.rounded.CheckBox
import androidx.compose.material.icons.rounded.Code
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material.icons.rounded.Schedule
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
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
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import net.zerotrust.notes.KeepSemanticPalette
import net.zerotrust.notes.currentKeepPalette
import net.zerotrust.notes.ui.components.KeepColorPaletteSelector
import net.zerotrust.notes.ui.components.KeepSheetOptionItem
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@Composable
fun EditorBottomToolbar(
    editorState: NoteEditorState,
    backgroundColor: Color,
    statsText: String,
    onOpenInsertSheet: () -> Unit,
    onOpenColorAndLabelSheet: () -> Unit
) {
    val palette = currentKeepPalette()

    Surface(color = backgroundColor, tonalElevation = 1.dp) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .imePadding()
        ) {
            if (!editorState.isChecklist && !editorState.isPreviewMode) {
                KeepMarkdownAccessoryBar(
                    palette = palette,
                    onBold = { editorState.applyMarkdownWrap("**", "**") },
                    onItalic = { editorState.applyMarkdownWrap("*", "*") },
                    onStrikethrough = { editorState.applyMarkdownWrap("~~", "~~") },
                    onInlineCode = { editorState.applyMarkdownWrap("`", "`") },
                    onQuote = { editorState.applyLinePrefix("> ") },
                    onHeading = { editorState.applyLinePrefix("## ") },
                    onBulletList = { editorState.applyLinePrefix("- ") },
                    onInsertDateTime = {
                        val timeNow = SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault()).format(Date())
                        editorState.applyInsertText(timeNow)
                    }
                )
                HorizontalDivider(color = palette.divider.copy(alpha = 0.5f), thickness = 0.6.dp)
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .padding(horizontal = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    IconButton(onClick = onOpenInsertSheet, modifier = Modifier.size(38.dp)) {
                        Icon(Icons.Rounded.AddBox, contentDescription = "添加内容", tint = palette.textSecondary, modifier = Modifier.size(20.dp))
                    }
                    IconButton(onClick = { editorState.toggleChecklistMode() }, modifier = Modifier.size(38.dp)) {
                        Icon(
                            imageVector = if (editorState.isChecklist) Icons.AutoMirrored.Rounded.Notes else Icons.Rounded.CheckBox,
                            contentDescription = if (editorState.isChecklist) "切换纯文本" else "切换核对清单",
                            tint = if (editorState.isChecklist) palette.primary else palette.textSecondary,
                            modifier = Modifier.size(20.dp)
                        )
                    }
                    IconButton(onClick = onOpenColorAndLabelSheet, modifier = Modifier.size(38.dp)) {
                        Icon(Icons.Rounded.Palette, contentDescription = "颜色与标签", tint = palette.textSecondary, modifier = Modifier.size(20.dp))
                    }
                    IconButton(onClick = { editorState.undo() }, enabled = editorState.canUndo, modifier = Modifier.size(36.dp)) {
                        Icon(
                            Icons.AutoMirrored.Rounded.Undo,
                            contentDescription = "撤销",
                            tint = if (editorState.canUndo) palette.textPrimary else palette.textMuted.copy(alpha = 0.35f),
                            modifier = Modifier.size(19.dp)
                        )
                    }
                    IconButton(onClick = { editorState.redo() }, enabled = editorState.canRedo, modifier = Modifier.size(36.dp)) {
                        Icon(
                            Icons.AutoMirrored.Rounded.Redo,
                            contentDescription = "重做",
                            tint = if (editorState.canRedo) palette.textPrimary else palette.textMuted.copy(alpha = 0.35f),
                            modifier = Modifier.size(19.dp)
                        )
                    }
                }

                Text(
                    text = statsText,
                    fontSize = 11.5.sp,
                    color = palette.textMuted,
                    modifier = Modifier
                        .padding(end = 8.dp)
                        .clickable { editorState.showDetailedStats = !editorState.showDetailedStats }
                )
            }
        }
    }
}

@Composable
private fun KeepMarkdownAccessoryBar(
    palette: KeepSemanticPalette,
    onBold: () -> Unit,
    onItalic: () -> Unit,
    onStrikethrough: () -> Unit,
    onInlineCode: () -> Unit,
    onQuote: () -> Unit,
    onHeading: () -> Unit,
    onBulletList: () -> Unit,
    onInsertDateTime: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(38.dp)
            .horizontalScroll(rememberScrollState())
            .padding(horizontal = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        MarkdownAccessoryButton(label = "B", fontWeight = FontWeight.Bold, onClick = onBold, palette = palette)
        MarkdownAccessoryButton(label = "I", fontStyle = FontStyle.Italic, onClick = onItalic, palette = palette)
        MarkdownAccessoryButton(label = "S", textDecoration = TextDecoration.LineThrough, onClick = onStrikethrough, palette = palette)
        MarkdownAccessoryButton(label = "</>", fontFamily = FontFamily.Monospace, onClick = onInlineCode, palette = palette)
        MarkdownAccessoryButton(label = ">", onClick = onQuote, palette = palette)
        MarkdownAccessoryButton(label = "H", fontWeight = FontWeight.SemiBold, onClick = onHeading, palette = palette)
        MarkdownAccessoryButton(label = "-", onClick = onBulletList, palette = palette)
        MarkdownAccessoryButton(
            label = "时间",
            leadingIcon = Icons.Rounded.Schedule,
            onClick = onInsertDateTime,
            palette = palette
        )
    }
}

@Composable
private fun MarkdownAccessoryButton(
    label: String,
    leadingIcon: ImageVector? = null,
    fontWeight: FontWeight = FontWeight.Normal,
    fontStyle: FontStyle = FontStyle.Normal,
    textDecoration: TextDecoration = TextDecoration.None,
    fontFamily: FontFamily = FontFamily.Default,
    onClick: () -> Unit,
    palette: KeepSemanticPalette
) {
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(6.dp),
        color = palette.chipBg,
        modifier = Modifier.height(28.dp)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            if (leadingIcon != null) {
                Icon(
                    imageVector = leadingIcon,
                    contentDescription = null,
                    tint = palette.chipText,
                    modifier = Modifier.size(13.dp)
                )
                Spacer(modifier = Modifier.width(4.dp))
            }
            Text(
                text = label,
                fontSize = 12.sp,
                fontWeight = fontWeight,
                fontStyle = fontStyle,
                textDecoration = textDecoration,
                fontFamily = fontFamily,
                color = palette.chipText
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun EditorColorAndLabelSheet(
    editorState: NoteEditorState,
    availableLabels: List<String>,
    onAddCustomLabel: (String) -> List<String>,
    onDismiss: () -> Unit
) {
    val palette = currentKeepPalette()
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var localLabels by remember(availableLabels) { mutableStateOf(availableLabels) }
    var customTagInput by remember { mutableStateOf("") }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = palette.surface
    ) {
        HardenSensitiveWindow()
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .imePadding()
                .navigationBarsPadding()
                .padding(horizontal = 20.dp, vertical = 10.dp)
        ) {
            Text("颜色", fontSize = 13.sp, fontWeight = FontWeight.Medium, color = palette.textSecondary, modifier = Modifier.padding(bottom = 12.dp))
            KeepColorPaletteSelector(
                selectedColorKey = editorState.colorKey,
                onSelectColor = { editorState.updateColorKey(it) }
            )
            Spacer(modifier = Modifier.height(18.dp))
            HorizontalDivider(color = palette.divider)
            Spacer(modifier = Modifier.height(14.dp))
            Text("标签", fontSize = 13.sp, fontWeight = FontWeight.Medium, color = palette.textSecondary, modifier = Modifier.padding(bottom = 8.dp))
            LazyRow(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.padding(bottom = 10.dp)
            ) {
                items(localLabels) { lbl ->
                    FilterChip(
                        selected = lbl in editorState.tags,
                        onClick = { editorState.toggleTag(lbl) },
                        leadingIcon = { Icon(Icons.AutoMirrored.Rounded.Label, contentDescription = null, modifier = Modifier.size(16.dp)) },
                        label = { Text(lbl) }
                    )
                }
            }
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedTextField(
                    value = customTagInput,
                    onValueChange = { customTagInput = it.replace("#", "") },
                    label = { Text("添加新标签") },
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
                Button(
                    onClick = {
                        val clean = customTagInput.trim()
                        if (clean.isNotEmpty()) {
                            localLabels = onAddCustomLabel(clean)
                            editorState.addTagIfAbsent(clean)
                            customTagInput = ""
                        }
                    }
                ) { Text("添加") }
            }
            Spacer(modifier = Modifier.height(12.dp))
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun EditorInsertToolsSheet(
    editorState: NoteEditorState,
    onDismiss: () -> Unit
) {
    val palette = currentKeepPalette()
    ModalBottomSheet(onDismissRequest = onDismiss, containerColor = palette.surface) {
        HardenSensitiveWindow()
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .navigationBarsPadding()
                .padding(horizontal = 16.dp, vertical = 8.dp)
        ) {
            KeepSheetOptionItem(
                icon = if (editorState.isChecklist) Icons.AutoMirrored.Rounded.Notes else Icons.Rounded.CheckBox,
                title = if (editorState.isChecklist) "转为普通文本" else "转为核对清单",
                subtitle = if (editorState.isChecklist) "将所有清单项合并为普通段落" else "每一行自动变为可勾选列表项",
                onClick = { onDismiss(); editorState.toggleChecklistMode() }
            )
            KeepSheetOptionItem(
                icon = Icons.Rounded.Key,
                title = "插入 2FA 备用码 / 凭证模板",
                subtitle = "快速填入结构化账号与恢复码格式",
                onClick = { onDismiss(); editorState.insertCredentialTemplate() }
            )
            KeepSheetOptionItem(
                icon = Icons.Rounded.Code,
                title = "插入代码块",
                subtitle = "适合保存 SSH 命令或配置片段",
                onClick = { onDismiss(); editorState.insertCodeBlock() }
            )
            Spacer(modifier = Modifier.height(12.dp))
        }
    }
}
