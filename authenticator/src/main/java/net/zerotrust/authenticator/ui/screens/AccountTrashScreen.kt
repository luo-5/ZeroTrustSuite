package net.zerotrust.authenticator.ui.screens

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import net.zerotrust.authenticator.AccountPolicy
import net.zerotrust.authenticator.TotpAccount
import net.zerotrust.ui.components.HardenSensitiveWindow
import net.zerotrust.ui.theme.LocalZeroTrustColors

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun AccountTrashScreen(
    accounts: List<TotpAccount>,
    snackbar: SnackbarHostState,
    onBack: () -> Unit,
    onRestore: (String) -> Unit,
    onDelete: (Set<String>) -> Unit
) {
    HardenSensitiveWindow()
    BackHandler(onBack = onBack)
    val colors = LocalZeroTrustColors.current
    val trash = remember(accounts) { accounts.filter { it.isTrashed }.sortedByDescending { it.trashedAt } }
    var confirmation by remember(trash) { mutableStateOf(emptySet<String>()) }
    Scaffold(
        snackbarHost = { SnackbarHost(snackbar) },
        topBar = {
            TopAppBar(
                title = { Text("回收站") },
                navigationIcon = {
                    IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, "返回") }
                },
                actions = {
                    TextButton(
                        enabled = trash.isNotEmpty(),
                        onClick = { confirmation = trash.mapTo(hashSetOf()) { it.id } }
                    ) { Text("清空回收站") }
                }
            )
        }
    ) { inset ->
        LazyColumn(
            modifier = Modifier.fillMaxSize().padding(inset),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            item {
                Text(
                    if (trash.isEmpty()) "回收站为空" else "令牌保留 30 天。永久删除后无法在此恢复。",
                    style = MaterialTheme.typography.bodyMedium, color = colors.textSecondary
                )
            }
            items(trash, key = { it.id }) { account ->
                Surface(shape = MaterialTheme.shapes.large, color = colors.surfaceContainerLow) {
                    Column(Modifier.fillMaxWidth().padding(16.dp)) {
                        Text(account.issuer, style = MaterialTheme.typography.titleMedium, maxLines = 1,
                            overflow = TextOverflow.Ellipsis)
                        Text(account.name, maxLines = 1, overflow = TextOverflow.Ellipsis, color = colors.textSecondary)
                        val elapsed = (System.currentTimeMillis() - account.trashedAt).coerceAtLeast(0L)
                        val days = (30 - elapsed / AccountPolicy.DAY_MS).coerceAtLeast(0)
                        Text("剩余 $days 天", style = MaterialTheme.typography.labelMedium, color = colors.textSecondary)
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                            TextButton(onClick = { onRestore(account.id) }) { Text("恢复") }
                            TextButton(onClick = { confirmation = setOf(account.id) }) {
                                Text("永久删除", color = colors.danger)
                            }
                        }
                    }
                }
            }
        }
    }
    if (confirmation.isNotEmpty()) {
        AlertDialog(
            onDismissRequest = { confirmation = emptySet() },
            title = { HardenSensitiveWindow(); Text("永久删除 ${confirmation.size} 个令牌？") },
            text = { Text("下次同步会传递删除记录。请确认你还有其他方式登录相应账号。") },
            confirmButton = {
                TextButton(onClick = {
                    val ids = confirmation
                    confirmation = emptySet()
                    onDelete(ids)
                }) { Text("验证身份并删除", color = colors.danger) }
            },
            dismissButton = { TextButton(onClick = { confirmation = emptySet() }) { Text("取消") } }
        )
    }
}

@Composable
internal fun AccountTagStrip(tags: List<String>, selected: String?, onSelect: (String?) -> Unit) {
    if (tags.isEmpty()) return
    Row(
        modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).padding(horizontal = 16.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        FilterChip(selected = selected == null, onClick = { onSelect(null) }, label = { Text("全部") })
        tags.forEach { tag ->
            FilterChip(selected = selected == tag, onClick = { onSelect(tag) }, label = { Text(tag) })
        }
    }
}
