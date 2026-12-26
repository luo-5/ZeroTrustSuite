package net.zerotrust.notes.ui.screens

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import net.zerotrust.notes.sync.NotesVersionDiffCalculator
import net.zerotrust.notes.sync.NotesVersionPreview
import net.zerotrust.ui.components.HardenSensitiveWindow

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun NotesVersionDiffScreen(preview: NotesVersionPreview, onBack: () -> Unit, onConfirm: () -> Unit) {
    HardenSensitiveWindow()
    BackHandler(onBack = onBack)
    val diff = preview.diff
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("对比差异") },
                navigationIcon = {
                    IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Rounded.ArrowBack, "返回版本列表") }
                }
            )
        },
        bottomBar = {
            Surface(shadowElevation = 4.dp) {
                Column(Modifier.navigationBarsPadding().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    val action = if (preview.historical) "授权恢复历史版本" else "恢复所选版本"
                    Text(
                        "$action 前将保存本机快照。恢复按合并规则处理，保留冲突副本。差异列表仅反映两个版本的内容。",
                        style = MaterialTheme.typography.bodySmall
                    )
                    Button(onClick = onConfirm, modifier = Modifier.fillMaxWidth()) { Text("确认恢复此版本") }
                }
            }
        }
    ) { inset ->
        LazyColumn(
            Modifier.padding(inset).fillMaxSize().padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            item {
                Text("本机 → 云端  ${preview.version.versionId}", maxLines = 2, overflow = TextOverflow.Ellipsis)
                Text(
                    "新增 ${diff.added.size}    移除 ${diff.removed.size}    修改 ${diff.modified.size}",
                    style = MaterialTheme.typography.titleMedium, modifier = Modifier.padding(vertical = 8.dp)
                )
            }
            if (diff.isEmpty) item { Text("便签内容相同") }
            section("新增", diff.added)
            section("移除", diff.removed)
            section("修改", diff.modified)
        }
    }
}

private fun LazyListScope.section(label: String, entries: List<NotesVersionDiffCalculator.Entry>) {
    if (entries.isEmpty()) return
    item { Text(label, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary) }
    items(entries) { entry ->
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = MaterialTheme.shapes.medium,
            color = MaterialTheme.colorScheme.surfaceContainerLow
        ) {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(entry.title, style = MaterialTheme.typography.titleSmall, maxLines = 2, overflow = TextOverflow.Ellipsis)
                for (line in entry.lines) {
                    val color = when {
                        line.startsWith("+") -> MaterialTheme.colorScheme.primary
                        line.startsWith("−") -> MaterialTheme.colorScheme.error
                        else -> MaterialTheme.colorScheme.onSurfaceVariant
                    }
                    Text(line, style = MaterialTheme.typography.bodyMedium, color = color, maxLines = 3, overflow = TextOverflow.Ellipsis)
                }
            }
        }
    }
}
