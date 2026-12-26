package net.zerotrust.notes.ui.editor

import net.zerotrust.ui.components.HardenSensitiveWindow
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Label
import androidx.compose.material.icons.rounded.Archive
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.FileCopy
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.SaveAlt
import androidx.compose.material.icons.rounded.Share
import androidx.compose.material.icons.rounded.Unarchive
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Icon
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.material.icons.rounded.Timer
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import net.zerotrust.notes.NoteExpiry
import net.zerotrust.notes.NoteExpiryPreset
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import net.zerotrust.notes.KeepSemanticPalette
import net.zerotrust.notes.ui.components.KeepSheetOptionItem

@Composable
internal fun EditorTagsRow(editorState: NoteEditorState, palette: KeepSemanticPalette) {
    if (!editorState.isLocked && editorState.tags.isEmpty()) return
    Spacer(modifier = Modifier.height(16.dp))
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .horizontalScroll(rememberScrollState())
            .padding(vertical = 4.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        if (editorState.isLocked) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .background(palette.chipBg, RoundedCornerShape(8.dp))
                    .padding(horizontal = 10.dp, vertical = 5.dp)
            ) {
                Icon(Icons.Rounded.Lock, contentDescription = null, tint = palette.chipText, modifier = Modifier.size(13.dp))
                Spacer(modifier = Modifier.width(4.dp))
                Text(text = "已加锁", fontSize = 12.sp, color = palette.chipText)
            }
        }
        editorState.tags.forEach { tag ->
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .background(palette.chipBg, RoundedCornerShape(8.dp))
                    .clickable { editorState.removeTag(tag) }
                    .padding(horizontal = 10.dp, vertical = 5.dp)
            ) {
                Text(text = tag, fontSize = 12.sp, color = palette.chipText)
                Spacer(modifier = Modifier.width(6.dp))
                Icon(Icons.Rounded.Close, contentDescription = "移除标签", tint = palette.textMuted, modifier = Modifier.size(12.dp))
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
internal fun EditorMoreActionsSheet(
    editorState: NoteEditorState,
    palette: KeepSemanticPalette,
    onDismiss: () -> Unit,
    onChangeExpiry: (NoteExpiryPreset) -> Unit,
    onToggleArchive: () -> Unit,
    onMoveToTrash: () -> Unit,
    onDuplicate: () -> Unit,
    onCopyAll: () -> Unit,
    onShare: () -> Unit,
    onExportMd: () -> Unit,
    onExportZtnote: () -> Unit,
    onOpenLabels: () -> Unit
) {
    var showPresets by remember { mutableStateOf(false) }
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheetState, containerColor = palette.surface) {
        HardenSensitiveWindow()
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .navigationBarsPadding()
                .padding(horizontal = 16.dp, vertical = 8.dp)
        ) {
            KeepSheetOptionItem(
                icon = if (editorState.isArchived) Icons.Rounded.Unarchive else Icons.Rounded.Archive,
                title = if (editorState.isArchived) "取消归档" else "归档",
                subtitle = if (editorState.isArchived) "移回主记事列表" else "从主页收起并归入归档区",
                onClick = { onDismiss(); onToggleArchive() }
            )
            KeepSheetOptionItem(
                icon = Icons.Rounded.Timer,
                title = "定时自动销毁",
                subtitle = NoteExpiry.label(editorState.expiresAt, System.currentTimeMillis()) ?: "永不",
                onClick = { showPresets = !showPresets }
            )
            if (showPresets) {
                Text(
                    "从验证通过时起计时。到期永久移除，不进入回收站。已有备份和导出的文件仍会保留。",
                    color = palette.textSecondary, fontSize = 13.sp,
                    modifier = Modifier.padding(horizontal = 12.dp)
                )
                FlowRow(
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 12.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    NoteExpiryPreset.entries.forEach { preset ->
                        AssistChip(
                            onClick = { onDismiss(); onChangeExpiry(preset) },
                            enabled = preset != NoteExpiryPreset.NEVER || editorState.expiresAt > 0,
                            label = { Text(preset.label) }
                        )
                    }
                }
            }
            KeepSheetOptionItem(
                icon = Icons.Rounded.Delete,
                title = "删除",
                subtitle = "移入回收站，30 天内可随时还原",
                onClick = { onDismiss(); onMoveToTrash() }
            )
            KeepSheetOptionItem(
                icon = Icons.Rounded.FileCopy,
                title = "创建副本",
                subtitle = "复制当前便签生成新卡片",
                onClick = { onDismiss(); onDuplicate() }
            )
            KeepSheetOptionItem(
                icon = Icons.Rounded.ContentCopy,
                title = "安全复制全文",
                subtitle = "复制至剪贴板并在 30 秒后自动清除",
                onClick = { onDismiss(); onCopyAll() }
            )
            KeepSheetOptionItem(
                icon = Icons.Rounded.Share,
                title = "分享为 Markdown",
                subtitle = "调用系统面板分享本篇纯文本内容",
                onClick = { onDismiss(); onShare() }
            )
            KeepSheetOptionItem(
                icon = Icons.Rounded.SaveAlt,
                title = "导出为 Markdown (.md)",
                subtitle = "将当前记事明文保存为本地 .md 文件",
                onClick = { onDismiss(); onExportMd() }
            )
            KeepSheetOptionItem(
                icon = Icons.Rounded.Lock,
                title = "导出加密单篇备份 (.ztnote)",
                subtitle = "使用独立口令 ZeroTrust V3 加密封装单篇记事",
                onClick = { onDismiss(); onExportZtnote() }
            )
            KeepSheetOptionItem(
                icon = Icons.AutoMirrored.Rounded.Label,
                title = "标签与颜色",
                subtitle = "为此便签分配分类标签与背景色",
                onClick = { onDismiss(); onOpenLabels() }
            )
            Spacer(modifier = Modifier.height(12.dp))
        }
    }
}
