package net.zerotrust.notes.ui.components

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Label
import androidx.compose.material.icons.rounded.Archive
import androidx.compose.material.icons.rounded.CloudSync
import androidx.compose.material.icons.rounded.Delete
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.Lightbulb
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Nfc
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import net.zerotrust.notes.KeepDrawerSection
import net.zerotrust.notes.currentKeepPalette

/**
 * 侧边导航抽屉内容：
 * - 自动过滤仅属于未解锁私密便签的私有标签；
 * - 外观主题入口统一收口至安全与外观中心。
 */
@Composable
fun KeepNavigationDrawerContent(
    currentSection: KeepDrawerSection,
    selectedLabel: String?,
    visibleLabels: List<String>,
    notesCount: Int,
    lockedCount: Int,
    archiveCount: Int,
    trashCount: Int,
    onSelectSection: (KeepDrawerSection, String?) -> Unit,
    onAddLabelClick: () -> Unit,
    onOpenSyncCenter: () -> Unit,
    onOpenNfcWizard: () -> Unit,
    onImportBackup: () -> Unit,
    onOpenSecurityCenter: () -> Unit
) {
    val palette = currentKeepPalette()

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(vertical = 12.dp)
    ) {
        Text(
            text = "ZeroTrust Notes",
            fontSize = 20.sp,
            fontWeight = FontWeight.Medium,
            color = palette.textPrimary,
            modifier = Modifier.padding(horizontal = 24.dp, vertical = 16.dp)
        )

        DrawerNavRow(
            icon = Icons.Rounded.Lightbulb,
            label = "记事",
            badge = notesCount.takeIf { it > 0 }?.toString(),
            selected = currentSection == KeepDrawerSection.NOTES && selectedLabel == null,
            onClick = { onSelectSection(KeepDrawerSection.NOTES, null) }
        )

        DrawerNavRow(
            icon = Icons.Rounded.Lock,
            label = "私密保险箱",
            badge = lockedCount.takeIf { it > 0 }?.toString(),
            selected = currentSection == KeepDrawerSection.LOCKED,
            onClick = { onSelectSection(KeepDrawerSection.LOCKED, null) }
        )

        HorizontalDivider(color = palette.divider, modifier = Modifier.padding(vertical = 8.dp))

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 24.dp, vertical = 6.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "标签",
                fontSize = 12.sp,
                fontWeight = FontWeight.Medium,
                color = palette.textSecondary
            )
            Text(
                text = "新建",
                fontSize = 12.sp,
                fontWeight = FontWeight.Medium,
                color = palette.primary,
                modifier = Modifier.clickable(onClick = onAddLabelClick)
            )
        }

        visibleLabels.forEach { lbl ->
            DrawerNavRow(
                icon = Icons.AutoMirrored.Rounded.Label,
                label = lbl,
                selected = currentSection == KeepDrawerSection.LABEL && selectedLabel == lbl,
                onClick = { onSelectSection(KeepDrawerSection.LABEL, lbl) }
            )
        }

        HorizontalDivider(color = palette.divider, modifier = Modifier.padding(vertical = 8.dp))

        DrawerNavRow(
            icon = Icons.Rounded.Archive,
            label = "归档",
            badge = archiveCount.takeIf { it > 0 }?.toString(),
            selected = currentSection == KeepDrawerSection.ARCHIVE,
            onClick = { onSelectSection(KeepDrawerSection.ARCHIVE, null) }
        )

        DrawerNavRow(
            icon = Icons.Rounded.Delete,
            label = "回收站",
            badge = trashCount.takeIf { it > 0 }?.toString(),
            selected = currentSection == KeepDrawerSection.TRASH,
            onClick = { onSelectSection(KeepDrawerSection.TRASH, null) }
        )

        HorizontalDivider(color = palette.divider, modifier = Modifier.padding(vertical = 8.dp))

        DrawerNavRow(
            icon = Icons.Rounded.CloudSync,
            label = "云同步与备份中心",
            selected = false,
            onClick = onOpenSyncCenter
        )

        DrawerNavRow(
            icon = Icons.Rounded.Nfc,
            label = "NFC 冷备份与分片",
            selected = false,
            onClick = onOpenNfcWizard
        )

        DrawerNavRow(
            icon = Icons.Rounded.FolderOpen,
            label = "导入备份或单篇 (.ztbak / .ztnote)",
            selected = false,
            onClick = onImportBackup
        )

        DrawerNavRow(
            icon = Icons.Rounded.Security,
            label = "安全与外观中心",
            selected = false,
            onClick = onOpenSecurityCenter
        )
    }
}

@Composable
fun DrawerNavRow(
    icon: ImageVector,
    label: String,
    badge: String? = null,
    selected: Boolean,
    onClick: () -> Unit
) {
    val palette = currentKeepPalette()
    val bg = if (selected) palette.primaryContainer else Color.Transparent
    val fg = if (selected) palette.onPrimaryContainer else palette.textPrimary

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 12.dp, vertical = 2.dp)
            .background(bg, RoundedCornerShape(24.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.weight(1f)
        ) {
            Icon(
                imageVector = icon,
                contentDescription = label,
                tint = fg,
                modifier = Modifier.size(21.dp)
            )
            Spacer(modifier = Modifier.width(16.dp))
            Text(
                text = label,
                fontSize = 14.sp,
                fontWeight = if (selected) FontWeight.Medium else FontWeight.Normal,
                color = fg
            )
        }
        if (badge != null) {
            Text(
                text = badge,
                fontSize = 12.sp,
                color = if (selected) palette.onPrimaryContainer else palette.textMuted
            )
        }
    }
}
