package net.zerotrust.notes.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Label
import androidx.compose.material.icons.rounded.Archive
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.DeleteForever
import androidx.compose.material.icons.rounded.FormatColorReset
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Palette
import androidx.compose.material.icons.rounded.PushPin
import androidx.compose.material.icons.rounded.RestoreFromTrash
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import net.zerotrust.notes.KeepNoteColor
import net.zerotrust.notes.currentKeepPalette

@Composable
fun KeepContextualSelectionBar(
    selectedCount: Int,
    isInTrash: Boolean,
    onClearSelection: () -> Unit,
    onTogglePinSelected: () -> Unit,
    onOpenColorPalette: () -> Unit,
    onToggleLockSelected: () -> Unit,
    onOpenLabelDialog: () -> Unit,
    onToggleArchiveSelected: () -> Unit,
    onDeleteOrRestoreSelected: (restore: Boolean) -> Unit
) {
    val palette = currentKeepPalette()

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 14.dp, vertical = 8.dp)
            .height(48.dp)
            .background(palette.primaryContainer, RoundedCornerShape(24.dp))
            .padding(horizontal = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onClearSelection, modifier = Modifier.size(36.dp)) {
                Icon(Icons.Rounded.Close, contentDescription = "取消选择", tint = palette.onPrimaryContainer)
            }
            Text(
                text = "$selectedCount",
                fontSize = 17.sp,
                fontWeight = FontWeight.Medium,
                color = palette.onPrimaryContainer,
                modifier = Modifier.padding(start = 4.dp)
            )
        }

        if (isInTrash) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = { onDeleteOrRestoreSelected(true) }) {
                    Icon(Icons.Rounded.RestoreFromTrash, contentDescription = "还原便签", tint = palette.onPrimaryContainer)
                }
                IconButton(onClick = { onDeleteOrRestoreSelected(false) }) {
                    Icon(Icons.Rounded.DeleteForever, contentDescription = "彻底删除", tint = palette.danger)
                }
            }
        } else {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(onClick = onTogglePinSelected, modifier = Modifier.size(38.dp)) {
                    Icon(Icons.Rounded.PushPin, contentDescription = "固定", tint = palette.onPrimaryContainer, modifier = Modifier.size(20.dp))
                }
                IconButton(onClick = onOpenColorPalette, modifier = Modifier.size(38.dp)) {
                    Icon(Icons.Rounded.Palette, contentDescription = "颜色", tint = palette.onPrimaryContainer, modifier = Modifier.size(20.dp))
                }
                IconButton(onClick = onToggleLockSelected, modifier = Modifier.size(38.dp)) {
                    Icon(Icons.Rounded.Lock, contentDescription = "加锁或解锁", tint = palette.onPrimaryContainer, modifier = Modifier.size(20.dp))
                }
                IconButton(onClick = onOpenLabelDialog, modifier = Modifier.size(38.dp)) {
                    Icon(Icons.AutoMirrored.Rounded.Label, contentDescription = "分配标签", tint = palette.onPrimaryContainer, modifier = Modifier.size(20.dp))
                }
                IconButton(onClick = onToggleArchiveSelected, modifier = Modifier.size(38.dp)) {
                    Icon(Icons.Rounded.Archive, contentDescription = "归档", tint = palette.onPrimaryContainer, modifier = Modifier.size(20.dp))
                }
                IconButton(onClick = { onDeleteOrRestoreSelected(false) }, modifier = Modifier.size(38.dp)) {
                    Icon(Icons.Rounded.Delete, contentDescription = "删除", tint = palette.danger, modifier = Modifier.size(20.dp))
                }
            }
        }
    }
}

@Composable
fun KeepColorPaletteSelector(
    selectedColorKey: String,
    onSelectColor: (String) -> Unit
) {
    val palette = currentKeepPalette()
    LazyRow(
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.fillMaxWidth()
    ) {
        items(KeepNoteColor.entries) { keepColor ->
            val isSelected = selectedColorKey.equals(keepColor.key, ignoreCase = true)
            val bg = keepColor.resolveBackground(palette)
            val border = if (isSelected) palette.primary else palette.divider

            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                modifier = Modifier.clickable { onSelectColor(keepColor.key) }
            ) {
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier
                        .size(40.dp)
                        .clip(CircleShape)
                        .background(bg, CircleShape)
                        .border(if (isSelected) 2.dp else 1.dp, border, CircleShape)
                ) {
                    if (isSelected) {
                        Icon(Icons.Rounded.Check, contentDescription = keepColor.label, tint = palette.primary, modifier = Modifier.size(20.dp))
                    } else if (keepColor == KeepNoteColor.DEFAULT) {
                        Icon(Icons.Rounded.FormatColorReset, contentDescription = "默认", tint = palette.textMuted, modifier = Modifier.size(18.dp))
                    }
                }
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = keepColor.label,
                    fontSize = 11.sp,
                    color = if (isSelected) palette.primary else palette.textSecondary,
                    fontWeight = if (isSelected) FontWeight.Medium else FontWeight.Normal
                )
            }
        }
    }
}

@Composable
fun KeepSheetOptionItem(
    icon: ImageVector,
    title: String,
    subtitle: String,
    tint: Color? = null,
    onClick: () -> Unit
) {
    val palette = currentKeepPalette()
    val resolvedTint = tint ?: palette.textPrimary

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Icon(imageVector = icon, contentDescription = title, tint = resolvedTint, modifier = Modifier.size(22.dp))
        Spacer(modifier = Modifier.width(16.dp))
        Column {
            Text(text = title, fontSize = 15.sp, color = resolvedTint)
            Text(text = subtitle, fontSize = 12.sp, color = palette.textMuted)
        }
    }
}
