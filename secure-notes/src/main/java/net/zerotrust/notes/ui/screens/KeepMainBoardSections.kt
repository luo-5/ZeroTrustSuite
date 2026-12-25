package net.zerotrust.notes.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.ColorLens
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.SwapVert
import androidx.compose.material3.Icon
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import net.zerotrust.notes.KeepDrawerSection
import net.zerotrust.notes.KeepNoteColor
import net.zerotrust.notes.KeepSemanticPalette
import net.zerotrust.notes.NotesVaultRepository
import net.zerotrust.notes.currentKeepPalette
import net.zerotrust.notes.ui.NotesSheet
import net.zerotrust.notes.ui.NotesUiState
import net.zerotrust.notes.ui.NotesViewModel
import net.zerotrust.notes.ui.components.KeepContextualSelectionBar
import net.zerotrust.ui.security.ReAuthAction

@Composable
internal fun BoardSelectionBarHost(
    uiState: NotesUiState,
    viewModel: NotesViewModel,
    onRunProtectedBatchAction: (Set<String>, () -> Unit) -> Unit,
    onRequestReAuth: (ReAuthAction, () -> Unit) -> Unit,
    onRequestPinSetupIfNeeded: (() -> Unit) -> Unit
) {
    val targets = uiState.selectedNoteIds
    KeepContextualSelectionBar(
        selectedCount = targets.size,
        isInTrash = uiState.currentSection == KeepDrawerSection.TRASH,
        onClearSelection = viewModel::clearSelection,
        onTogglePinSelected = {
            onRunProtectedBatchAction(targets) {
                val shouldPin = uiState.notes.any { it.id in targets && !it.isPinned }
                viewModel.mutateNotes { list ->
                    list.map { n ->
                        if (n.id in targets) n.copy(isPinned = shouldPin, isArchived = false, updatedAt = System.currentTimeMillis())
                        else n
                    }
                }
            }
        },
        onOpenColorPalette = {
            onRunProtectedBatchAction(targets) { viewModel.openSheet(NotesSheet.BatchColorPicker) }
        },
        onToggleLockSelected = {
            val shouldLock = uiState.notes.any { it.id in targets && !it.isLocked }
            if (shouldLock) {
                onRequestPinSetupIfNeeded {
                    viewModel.mutateNotes("已为所选便签加锁") { list ->
                        list.map { n -> if (n.id in targets) n.copy(isLocked = true, updatedAt = System.currentTimeMillis()) else n }
                    }
                }
            } else {
                onRequestReAuth(ReAuthAction.UNLOCK_PRIVATE_NOTE) {
                    viewModel.mutateNotes("已解除所选便签隐私锁") { list ->
                        list.map { n -> if (n.id in targets) n.copy(isLocked = false, updatedAt = System.currentTimeMillis()) else n }
                    }
                }
            }
        },
        onOpenLabelDialog = {
            onRunProtectedBatchAction(targets) { viewModel.openSheet(NotesSheet.BatchLabelAssign) }
        },
        onToggleArchiveSelected = {
            onRunProtectedBatchAction(targets) {
                val shouldArchive = uiState.notes.any { it.id in targets && !it.isArchived }
                viewModel.mutateNotes(if (shouldArchive) "已归档所选便签" else "已取消归档") { list ->
                    list.map { n ->
                        if (n.id in targets) {
                            n.copy(
                                isArchived = shouldArchive,
                                isPinned = if (shouldArchive) false else n.isPinned,
                                updatedAt = System.currentTimeMillis()
                            )
                        } else n
                    }
                }
            }
        },
        onDeleteOrRestoreSelected = { restore ->
            if (uiState.currentSection == KeepDrawerSection.TRASH) {
                onRunProtectedBatchAction(targets) {
                    if (restore) {
                        val now = System.currentTimeMillis()
                        viewModel.mutateNotes("已从回收站还原") { list ->
                            list.map { n -> if (n.id in targets) n.copy(isTrashed = false, trashedAt = 0L, updatedAt = now) else n }
                        }
                    } else {
                        viewModel.openSheet(NotesSheet.ConfirmPermanentDelete(targets))
                    }
                }
            } else {
                onRunProtectedBatchAction(targets) {
                    val now = System.currentTimeMillis()
                    viewModel.mutateNotes("已移入回收站") { list ->
                        list.map { n -> if (n.id in targets) n.copy(isTrashed = true, trashedAt = now, isPinned = false, updatedAt = now) else n }
                    }
                }
            }
        }
    )
}

@Composable
internal fun BoardFilterAndSortHeader(
    uiState: NotesUiState,
    filteredCount: Int,
    onEmptyTrash: () -> Unit,
    onResetFilters: () -> Unit,
    onToggleColorBar: () -> Unit,
    onCycleSort: () -> Unit
) {
    val palette = currentKeepPalette()
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 3.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        val activeTitle = when (uiState.currentSection) {
            KeepDrawerSection.NOTES -> if (uiState.searchQuery.isNotEmpty()) "搜索结果 ($filteredCount)" else if (uiState.selectedColorFilter != null) "颜色筛选" else ""
            KeepDrawerSection.LOCKED -> "私密保险箱 ($filteredCount)"
            KeepDrawerSection.ARCHIVE -> "归档 ($filteredCount)"
            KeepDrawerSection.TRASH -> "回收站 ($filteredCount)"
            KeepDrawerSection.LABEL -> "${uiState.selectedLabelFilter ?: "标签"} ($filteredCount)"
        }
        if (activeTitle.isNotBlank()) {
            Text(text = activeTitle, fontSize = 12.5.sp, fontWeight = FontWeight.Medium, color = palette.primary)
        } else {
            Spacer(modifier = Modifier.width(1.dp))
        }

        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            if (uiState.currentSection == KeepDrawerSection.TRASH && filteredCount > 0) {
                Text(
                    text = "清空回收站",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium,
                    color = palette.danger,
                    modifier = Modifier.clickable(onClick = onEmptyTrash)
                )
            }
            if (uiState.currentSection != KeepDrawerSection.NOTES || uiState.selectedColorFilter != null) {
                Text(
                    text = "返回全部",
                    fontSize = 12.sp,
                    color = palette.textMuted,
                    modifier = Modifier.clickable(onClick = onResetFilters)
                )
            }
            Surface(
                onClick = onToggleColorBar,
                shape = RoundedCornerShape(6.dp),
                color = if (uiState.selectedColorFilter != null || uiState.showColorFilterBar) palette.primaryContainer else palette.chipBg
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.5.dp)
                ) {
                    val activeColorEnum = uiState.selectedColorFilter?.let { KeepNoteColor.fromKey(it) }
                    if (activeColorEnum != null) {
                        Box(
                            modifier = Modifier
                                .size(11.dp)
                                .clip(CircleShape)
                                .background(activeColorEnum.resolveBackground(palette), CircleShape)
                                .border(1.dp, palette.primary, CircleShape)
                        )
                    } else {
                        Icon(Icons.Rounded.ColorLens, contentDescription = "按颜色筛选", tint = palette.chipText, modifier = Modifier.size(14.dp))
                    }
                    Spacer(modifier = Modifier.width(3.dp))
                    Text(
                        text = activeColorEnum?.label ?: "颜色",
                        fontSize = 11.5.sp,
                        color = if (uiState.selectedColorFilter != null || uiState.showColorFilterBar) palette.primary else palette.chipText
                    )
                }
            }
            Surface(onClick = onCycleSort, shape = RoundedCornerShape(6.dp), color = palette.chipBg) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    modifier = Modifier.padding(horizontal = 7.dp, vertical = 2.5.dp)
                ) {
                    Icon(Icons.Rounded.SwapVert, contentDescription = "排序", tint = palette.chipText, modifier = Modifier.size(14.dp))
                    Spacer(modifier = Modifier.width(3.dp))
                    Text(text = uiState.sortOrder.shortLabel, fontSize = 11.5.sp, color = palette.chipText)
                }
            }
        }
    }
}

@Composable
internal fun ColorFilterStrip(
    selectedColorFilter: String?,
    onSelectColor: (String?) -> Unit,
    onClearAll: () -> Unit
) {
    val palette = currentKeepPalette()
    LazyRow(
        contentPadding = PaddingValues(horizontal = 16.dp, vertical = 6.dp),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.fillMaxWidth()
    ) {
        item(key = "filter_color_all") {
            Surface(
                onClick = onClearAll,
                shape = RoundedCornerShape(16.dp),
                color = if (selectedColorFilter == null) palette.primaryContainer else palette.chipBg
            ) {
                Text(
                    text = "全部",
                    fontSize = 12.sp,
                    fontWeight = if (selectedColorFilter == null) FontWeight.SemiBold else FontWeight.Normal,
                    color = if (selectedColorFilter == null) palette.primary else palette.chipText,
                    modifier = Modifier.padding(horizontal = 11.dp, vertical = 6.dp)
                )
            }
        }
        items(KeepNoteColor.entries, key = { it.key }) { keepColor ->
            val isSelected = selectedColorFilter?.equals(keepColor.key, ignoreCase = true) == true
            val dotBg = keepColor.resolveBackground(palette)
            val dotBorder = if (isSelected) palette.primary else palette.divider
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier
                    .size(28.dp)
                    .clip(CircleShape)
                    .background(dotBg, CircleShape)
                    .border(if (isSelected) 2.dp else 1.dp, dotBorder, CircleShape)
                    .clickable { onSelectColor(if (isSelected) null else keepColor.key) }
            ) {
                if (isSelected) {
                    Icon(Icons.Rounded.Check, contentDescription = keepColor.label, tint = palette.primary, modifier = Modifier.size(16.dp))
                }
            }
        }
    }
}

@Composable
internal fun TrashRetentionNotice(palette: KeepSemanticPalette) {
    Surface(
        color = palette.chipBg,
        shape = RoundedCornerShape(8.dp),
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 4.dp)
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
        ) {
            Icon(Icons.Rounded.Info, contentDescription = null, tint = palette.textMuted, modifier = Modifier.size(15.dp))
            Spacer(modifier = Modifier.width(6.dp))
            Text(
                text = "回收站中的记事将在移入超过 ${NotesVaultRepository.TRASH_RETENTION_DAYS} 天后自动彻底清理",
                fontSize = 11.5.sp,
                color = palette.textMuted
            )
        }
    }
}
