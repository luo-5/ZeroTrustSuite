package net.zerotrust.notes.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.GridItemSpan
import androidx.compose.foundation.lazy.grid.LazyGridScope
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Label
import androidx.compose.material.icons.rounded.Archive
import androidx.compose.material.icons.rounded.DeleteOutline
import androidx.compose.material.icons.rounded.Lightbulb
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Search
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import net.zerotrust.notes.KeepDrawerSection
import net.zerotrust.notes.NotePrivacyPolicy
import net.zerotrust.notes.SecureNote
import net.zerotrust.notes.currentKeepPalette

/**
 * 置顶 / 非置顶统一复用的 LazyVerticalGrid 分组渲染块
 */
fun LazyGridScope.keepNoteGridSection(
    headerTitle: String?,
    headerKey: String,
    notes: List<SecureNote>,
    isGridView: Boolean,
    selectedNoteIds: Set<String>,
    isSelectionMode: Boolean,
    sessionUnlockedNoteIds: Set<String>,
    highlightQuery: String,
    onNoteClick: (SecureNote, Boolean) -> Unit,
    onNoteLongClick: (SecureNote) -> Unit,
    onToggleChecklistItem: (note: SecureNote, itemId: String, newChecked: Boolean) -> Unit,
    onTagClick: (String) -> Unit
) {
    if (notes.isEmpty()) return

    if (!headerTitle.isNullOrBlank()) {
        item(
            span = { GridItemSpan(maxLineSpan) },
            key = headerKey
        ) {
            val palette = currentKeepPalette()
            Text(
                text = headerTitle,
                fontSize = 11.5.sp,
                fontWeight = FontWeight.Medium,
                color = palette.textSecondary,
                modifier = Modifier.padding(start = 4.dp, top = 6.dp, bottom = 2.dp)
            )
        }
    }

    items(
        items = notes,
        key = { it.id },
        contentType = { "keep_uniform_card" }
    ) { note ->
        val isSelected = note.id in selectedNoteIds
        val isLockedHidden = NotePrivacyPolicy.isNoteLockedHidden(note, sessionUnlockedNoteIds)
        KeepNoteCard(
            note = note,
            isGridView = isGridView,
            isSelected = isSelected,
            isSelectionMode = isSelectionMode,
            isLockedHidden = isLockedHidden,
            highlightQuery = highlightQuery,
            onClick = { onNoteClick(note, isLockedHidden) },
            onLongClick = { onNoteLongClick(note) },
            onToggleChecklistItem = { itemId, newChecked ->
                onToggleChecklistItem(note, itemId, newChecked)
            },
            onTagClick = onTagClick
        )
    }
}

@Composable
fun KeepNoteGridCanvas(
    pinnedNotes: List<SecureNote>,
    otherNotes: List<SecureNote>,
    isGridView: Boolean,
    selectedNoteIds: Set<String>,
    sessionUnlockedNoteIds: Set<String>,
    highlightQuery: String,
    onNoteClick: (SecureNote, Boolean) -> Unit,
    onNoteLongClick: (SecureNote) -> Unit,
    onToggleChecklistItem: (note: SecureNote, itemId: String, newChecked: Boolean) -> Unit,
    onTagClick: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val columnsCount = if (isGridView) 2 else 1
    val isSelectionMode = selectedNoteIds.isNotEmpty()

    LazyVerticalGrid(
        columns = GridCells.Fixed(columnsCount),
        modifier = modifier.fillMaxWidth(),
        contentPadding = PaddingValues(start = 14.dp, end = 14.dp, top = 6.dp, bottom = 24.dp),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        keepNoteGridSection(
            headerTitle = if (pinnedNotes.isNotEmpty()) "已固定" else null,
            headerKey = "header_pinned",
            notes = pinnedNotes,
            isGridView = isGridView,
            selectedNoteIds = selectedNoteIds,
            isSelectionMode = isSelectionMode,
            sessionUnlockedNoteIds = sessionUnlockedNoteIds,
            highlightQuery = highlightQuery,
            onNoteClick = onNoteClick,
            onNoteLongClick = onNoteLongClick,
            onToggleChecklistItem = onToggleChecklistItem,
            onTagClick = onTagClick
        )
        keepNoteGridSection(
            headerTitle = if (pinnedNotes.isNotEmpty() && otherNotes.isNotEmpty()) "其他" else null,
            headerKey = "header_others",
            notes = otherNotes,
            isGridView = isGridView,
            selectedNoteIds = selectedNoteIds,
            isSelectionMode = isSelectionMode,
            sessionUnlockedNoteIds = sessionUnlockedNoteIds,
            highlightQuery = highlightQuery,
            onNoteClick = onNoteClick,
            onNoteLongClick = onNoteLongClick,
            onToggleChecklistItem = onToggleChecklistItem,
            onTagClick = onTagClick
        )
    }
}

@Composable
fun KeepEmptyStateView(
    currentSection: KeepDrawerSection,
    hasSearch: Boolean
) {
    val palette = currentKeepPalette()
    val (icon, title) = when {
        hasSearch -> Pair(Icons.Rounded.Search, "没有匹配的记事")
        currentSection == KeepDrawerSection.LOCKED -> Pair(Icons.Rounded.Lock, "私密保险箱中没有记事")
        currentSection == KeepDrawerSection.ARCHIVE -> Pair(Icons.Rounded.Archive, "您归档的记事会显示在这里")
        currentSection == KeepDrawerSection.TRASH -> Pair(Icons.Rounded.DeleteOutline, "回收站中没有记事")
        currentSection == KeepDrawerSection.LABEL -> Pair(Icons.AutoMirrored.Rounded.Label, "没有带此标签的记事")
        else -> Pair(Icons.Rounded.Lightbulb, "您添加的记事会显示在这里")
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        contentAlignment = Alignment.Center
    ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            modifier = Modifier.padding(32.dp)
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = palette.textMuted.copy(alpha = 0.4f),
                modifier = Modifier.size(80.dp)
            )
            Spacer(modifier = Modifier.height(14.dp))
            Text(
                text = title,
                fontSize = 15.sp,
                color = palette.textSecondary
            )
        }
    }
}
