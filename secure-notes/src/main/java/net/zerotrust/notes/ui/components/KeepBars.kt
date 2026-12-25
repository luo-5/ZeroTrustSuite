package net.zerotrust.notes.ui.components

import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.CheckBox
import androidx.compose.material.icons.rounded.Clear
import androidx.compose.material.icons.rounded.CloudSync
import androidx.compose.material.icons.rounded.FolderOpen
import androidx.compose.material.icons.rounded.GridView
import androidx.compose.material.icons.rounded.Key
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.Menu
import androidx.compose.material.icons.rounded.Nfc
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.Shield
import androidx.compose.material.icons.rounded.Sync
import androidx.compose.material.icons.rounded.ViewAgenda
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.FloatingActionButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import net.zerotrust.notes.KeepDrawerSection
import net.zerotrust.notes.KeepNoteColor
import net.zerotrust.notes.currentKeepPalette

/**
 * 顶部悬浮胶囊搜索栏：仅保留 [抽屉菜单, 搜索输入, 网格/列表切换, 同步与安全枢纽]
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
fun KeepFloatingSearchBar(
    searchQuery: String,
    onSearchQueryChange: (String) -> Unit,
    currentSection: KeepDrawerSection,
    selectedLabel: String?,
    isGridView: Boolean,
    isSyncing: Boolean,
    onOpenDrawer: () -> Unit,
    onToggleGridView: () -> Unit,
    onSyncNow: () -> Unit,
    onOpenSyncCenter: () -> Unit,
    onImportBackupOrNote: () -> Unit,
    onOpenNfcWizard: () -> Unit,
    onOpenSecurityCenter: () -> Unit,
    onLockNow: () -> Unit
) {
    val palette = currentKeepPalette()
    var showHubMenu by remember { mutableStateOf(false) }

    val placeholderText = when (currentSection) {
        KeepDrawerSection.NOTES -> "搜索您的记事"
        KeepDrawerSection.LOCKED -> "在私密保险箱中搜索"
        KeepDrawerSection.ARCHIVE -> "在归档中搜索"
        KeepDrawerSection.TRASH -> "在回收站中搜索"
        KeepDrawerSection.LABEL -> "在「${selectedLabel ?: "标签"}」中搜索"
    }

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 14.dp, vertical = 8.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(48.dp)
                .background(palette.searchBarBg, RoundedCornerShape(24.dp))
                .padding(horizontal = 6.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            IconButton(
                onClick = onOpenDrawer,
                modifier = Modifier.size(40.dp)
            ) {
                Icon(
                    imageVector = Icons.Rounded.Menu,
                    contentDescription = "打开导航菜单",
                    tint = palette.textSecondary,
                    modifier = Modifier.size(22.dp)
                )
            }

            Box(
                modifier = Modifier
                    .weight(1f)
                    .padding(horizontal = 4.dp),
                contentAlignment = Alignment.CenterStart
            ) {
                if (searchQuery.isEmpty()) {
                    Text(
                        text = placeholderText,
                        color = palette.textSecondary,
                        fontSize = 15.5.sp,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                BasicTextField(
                    value = searchQuery,
                    onValueChange = onSearchQueryChange,
                    singleLine = true,
                    textStyle = TextStyle(color = palette.textPrimary, fontSize = 15.5.sp),
                    cursorBrush = SolidColor(palette.primary),
                    modifier = Modifier.fillMaxWidth()
                )
            }

            if (searchQuery.isNotEmpty()) {
                IconButton(
                    onClick = { onSearchQueryChange("") },
                    modifier = Modifier.size(36.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Clear,
                        contentDescription = "清除搜索",
                        tint = palette.textSecondary,
                        modifier = Modifier.size(20.dp)
                    )
                }
            }

            IconButton(
                onClick = onToggleGridView,
                modifier = Modifier.size(38.dp)
            ) {
                Icon(
                    imageVector = if (isGridView) Icons.Rounded.ViewAgenda else Icons.Rounded.GridView,
                    contentDescription = if (isGridView) "切换为单列视图" else "切换为双列网格",
                    tint = palette.textSecondary,
                    modifier = Modifier.size(21.dp)
                )
            }

            Box {
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier
                        .size(38.dp)
                        .clip(CircleShape)
                        .combinedClickable(
                            onClick = { showHubMenu = true },
                            onLongClick = onLockNow
                        )
                ) {
                    if (isSyncing) {
                        CircularProgressIndicator(
                            color = palette.primary,
                            modifier = Modifier.size(18.dp),
                            strokeWidth = 2.dp
                        )
                    } else {
                        Icon(
                            imageVector = Icons.Rounded.Shield,
                            contentDescription = "同步与安全枢纽",
                            tint = palette.primary,
                            modifier = Modifier.size(21.dp)
                        )
                    }
                }

                DropdownMenu(
                    expanded = showHubMenu,
                    onDismissRequest = { showHubMenu = false },
                    containerColor = palette.surface
                ) {
                    DropdownMenuItem(
                        text = { Text("立即云端同步") },
                        leadingIcon = { Icon(Icons.Rounded.Sync, contentDescription = null, tint = palette.primary) },
                        onClick = { showHubMenu = false; onSyncNow() }
                    )
                    DropdownMenuItem(
                        text = { Text("云同步与备份中心") },
                        leadingIcon = { Icon(Icons.Rounded.CloudSync, contentDescription = null, tint = palette.primary) },
                        onClick = { showHubMenu = false; onOpenSyncCenter() }
                    )
                    DropdownMenuItem(
                        text = { Text("导入加密备份 (.ztbak / .ztnote)") },
                        leadingIcon = { Icon(Icons.Rounded.FolderOpen, contentDescription = null, tint = palette.primary) },
                        onClick = { showHubMenu = false; onImportBackupOrNote() }
                    )
                    DropdownMenuItem(
                        text = { Text("NFC 冷备份与分片") },
                        leadingIcon = { Icon(Icons.Rounded.Nfc, contentDescription = null, tint = palette.primary) },
                        onClick = { showHubMenu = false; onOpenNfcWizard() }
                    )
                    DropdownMenuItem(
                        text = { Text("安全与外观中心") },
                        leadingIcon = { Icon(Icons.Rounded.Security, contentDescription = null, tint = palette.primary) },
                        onClick = { showHubMenu = false; onOpenSecurityCenter() }
                    )
                    HorizontalDivider(color = palette.divider)
                    DropdownMenuItem(
                        text = { Text("立即锁定金库") },
                        leadingIcon = { Icon(Icons.Rounded.Lock, contentDescription = null, tint = palette.danger) },
                        onClick = { showHubMenu = false; onLockNow() }
                    )
                }
            }
        }
    }
}

@Composable
fun KeepBottomQuickBar(
    onNewChecklist: () -> Unit,
    onNewLockedNote: () -> Unit,
    onNewCredentialTemplate: () -> Unit,
    onNewTextNote: () -> Unit
) {
    val palette = currentKeepPalette()

    Surface(color = palette.bottomBarBg, tonalElevation = 2.dp) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .navigationBarsPadding()
                .height(56.dp)
                .padding(horizontal = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                IconButton(onClick = onNewChecklist) {
                    Icon(Icons.Rounded.CheckBox, contentDescription = "新建清单", tint = palette.textSecondary)
                }
                IconButton(onClick = onNewLockedNote) {
                    Icon(Icons.Rounded.Lock, contentDescription = "新建私密记事", tint = palette.textSecondary)
                }
                IconButton(onClick = onNewCredentialTemplate) {
                    Icon(Icons.Rounded.Key, contentDescription = "新建密钥模板", tint = palette.textSecondary)
                }
            }

            FloatingActionButton(
                onClick = onNewTextNote,
                containerColor = palette.fabBg,
                contentColor = palette.fabContent,
                shape = RoundedCornerShape(16.dp),
                elevation = FloatingActionButtonDefaults.elevation(defaultElevation = 3.dp),
                modifier = Modifier.size(48.dp)
            ) {
                Icon(Icons.Rounded.Add, contentDescription = "新建记事", modifier = Modifier.size(26.dp))
            }
        }
    }
}
