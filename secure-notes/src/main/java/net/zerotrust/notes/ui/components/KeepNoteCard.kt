package net.zerotrust.notes.ui.components

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Fingerprint
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import net.zerotrust.notes.KeepNoteColor
import net.zerotrust.notes.NotePrivacyPolicy
import net.zerotrust.notes.SecureNote
import net.zerotrust.notes.currentKeepPalette
import java.util.Locale

private fun buildHighlightedString(
    text: String,
    query: String,
    highlightBg: Color = Color(0xFFFFD54F),
    highlightTextColor: Color = Color.Black
): AnnotatedString {
    if (query.isBlank() || !text.contains(query, ignoreCase = true)) {
        return AnnotatedString(text)
    }
    val builder = AnnotatedString.Builder()
    var start = 0
    val lowerText = text.lowercase(Locale.getDefault())
    val lowerQuery = query.lowercase(Locale.getDefault())

    while (start < text.length) {
        val index = lowerText.indexOf(lowerQuery, start)
        if (index == -1) {
            builder.append(text.substring(start))
            break
        }
        if (index > start) {
            builder.append(text.substring(start, index))
        }
        builder.pushStyle(
            SpanStyle(
                background = highlightBg,
                color = highlightTextColor,
                fontWeight = FontWeight.Bold
            )
        )
        builder.append(text.substring(index, index + query.length))
        builder.pop()
        start = index + query.length
    }
    return builder.toAnnotatedString()
}

/**
 * 统一固定尺寸方框卡片组件（双列 168.dp / 单列 118.dp）
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
fun KeepNoteCard(
    note: SecureNote,
    isGridView: Boolean,
    isSelected: Boolean,
    isSelectionMode: Boolean = false,
    isLockedHidden: Boolean,
    highlightQuery: String = "",
    onClick: () -> Unit,
    onLongClick: () -> Unit,
    onToggleChecklistItem: (itemId: String, newChecked: Boolean) -> Unit,
    onTagClick: (String) -> Unit
) {
    val palette = currentKeepPalette()
    val visibleColor = if (isLockedHidden) "DEFAULT" else note.colorKey
    val noteColor = remember(visibleColor) { KeepNoteColor.fromKey(visibleColor) }
    val cardBg = noteColor.resolveBackground(palette)
    val cardBorder = noteColor.resolveBorder(palette, isPinned = !isLockedHidden && note.isPinned, isSelected = isSelected)
    val borderWidth = if (isSelected) 2.dp else 1.dp
    val cardShape = RoundedCornerShape(12.dp)
    val uniformCardHeight = if (isGridView) 168.dp else 118.dp

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .height(uniformCardHeight)
            .background(cardBg, cardShape)
            .border(borderWidth, cardBorder, cardShape)
            .combinedClickable(onClick = onClick, onLongClick = onLongClick)
            .padding(14.dp),
        verticalArrangement = Arrangement.SpaceBetween
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f)
        ) {
            val imageCount = if (isLockedHidden) 0 else note.attachments.size
            if (note.title.isNotBlank() || note.isLocked || isSelected || imageCount > 0) {
                val displayTitle = if (isLockedHidden) {
                    NotePrivacyPolicy.MASKED_LOCKED_NOTE_TITLE
                } else {
                    note.title.ifBlank { if (note.isLocked) NotePrivacyPolicy.MASKED_LOCKED_NOTE_TITLE else "无标题" }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = buildHighlightedString(
                            text = displayTitle,
                            query = if (isLockedHidden) "" else highlightQuery
                        ),
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Medium,
                        color = palette.textPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f)
                    )

                    if (imageCount > 0) {
                        Text("$imageCount 张图片", fontSize = 11.sp, color = palette.textMuted)
                    }
                    if (isSelected) {
                        Icon(
                            imageVector = Icons.Rounded.CheckCircle,
                            contentDescription = "已选中",
                            tint = palette.primary,
                            modifier = Modifier
                                .padding(start = 6.dp)
                                .size(17.dp)
                        )
                    } else if (note.isLocked) {
                        Icon(
                            imageVector = if (isLockedHidden) Icons.Rounded.Lock else Icons.Rounded.LockOpen,
                            contentDescription = "私密锁",
                            tint = palette.textSecondary,
                            modifier = Modifier
                                .padding(start = 6.dp)
                                .size(15.dp)
                        )
                    }
                }
                Spacer(modifier = Modifier.height(6.dp))
            }

            if (isLockedHidden) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .weight(1f),
                    contentAlignment = Alignment.CenterStart
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(
                            imageVector = Icons.Rounded.Fingerprint,
                            contentDescription = null,
                            tint = palette.textSecondary,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = "已加锁 · 点按验证查看",
                            fontSize = 13.sp,
                            color = palette.textSecondary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            } else if (note.isChecklist && note.checklistItems.isNotEmpty()) {
                val uncheckedItems = remember(note.checklistItems) { note.checklistItems.filter { !it.isChecked } }
                val checkedItems = remember(note.checklistItems) { note.checklistItems.filter { it.isChecked } }
                val maxVisibleRows = if (isGridView) {
                    if (checkedItems.isNotEmpty()) 2 else 3
                } else {
                    1
                }

                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    uncheckedItems.take(maxVisibleRows).forEach { item ->
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Box(
                                contentAlignment = Alignment.Center,
                                modifier = Modifier
                                    .size(20.dp)
                                    .clickable(enabled = !isSelectionMode) { onToggleChecklistItem(item.id, true) }
                            ) {
                                Box(
                                    modifier = Modifier
                                        .size(14.dp)
                                        .border(1.3.dp, palette.textSecondary, RoundedCornerShape(3.dp))
                                )
                            }
                            Spacer(modifier = Modifier.width(6.dp))
                            Text(
                                text = buildHighlightedString(item.text.ifBlank { "列表项" }, highlightQuery),
                                fontSize = 13.sp,
                                color = palette.textSecondary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }

                    if (checkedItems.isNotEmpty()) {
                        Text(
                            text = "+ ${checkedItems.size} 个已完成项",
                            fontSize = 11.5.sp,
                            color = palette.textMuted,
                            maxLines = 1,
                            modifier = Modifier.padding(top = 2.dp)
                        )
                    }
                }
            } else if (note.content.isNotBlank()) {
                val cleanSnippet = remember(note.content) {
                    note.content.lines()
                        .filter { it.isNotBlank() && !it.trim().startsWith("```") }
                        .take(5)
                        .joinToString("\n") {
                            it.replace(Regex("^(- \\[[x ]\\]\\s*|[#*->•\\s]+)"), "").trim()
                        }
                        .trim()
                }
                if (cleanSnippet.isNotBlank()) {
                    Text(
                        text = buildHighlightedString(cleanSnippet, highlightQuery),
                        fontSize = 13.sp,
                        lineHeight = 18.sp,
                        color = palette.textSecondary,
                        maxLines = if (isGridView) {
                            if (note.tags.isNotEmpty()) 3 else 4
                        } else {
                            if (note.tags.isNotEmpty()) 1 else 2
                        },
                        overflow = TextOverflow.Ellipsis
                    )
                }
            }
        }

        NoteExpiryChip(note.expiresAt, palette, hidden = isLockedHidden)
        if (!isLockedHidden && note.tags.isNotEmpty()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 6.dp),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                note.tags.take(2).forEach { tag ->
                    Box(
                        modifier = Modifier
                            .background(palette.chipBg, RoundedCornerShape(8.dp))
                            .clickable(enabled = !isSelectionMode) { onTagClick(tag) }
                            .padding(horizontal = 8.dp, vertical = 3.dp)
                    ) {
                        Text(
                            text = tag,
                            fontSize = 11.sp,
                            color = palette.chipText,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
                if (note.tags.size > 2) {
                    Box(
                        modifier = Modifier
                            .background(palette.chipBg, RoundedCornerShape(8.dp))
                            .padding(horizontal = 6.dp, vertical = 3.dp)
                    ) {
                        Text(
                            text = "+${note.tags.size - 2}",
                            fontSize = 11.sp,
                            color = palette.chipText,
                            maxLines = 1
                        )
                    }
                }
            }
        }
    }
}
