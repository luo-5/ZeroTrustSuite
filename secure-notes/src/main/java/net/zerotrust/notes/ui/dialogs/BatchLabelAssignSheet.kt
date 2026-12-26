package net.zerotrust.notes.ui.dialogs

import net.zerotrust.ui.components.HardenSensitiveWindow
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Label
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import net.zerotrust.notes.SecureNote
import net.zerotrust.notes.currentKeepPalette

/**
 * 批量多选标签分配弹窗：支持一次勾选/取消多个标签并统一应用到多篇选定笔记
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun BatchLabelAssignSheet(
    selectedNotes: List<SecureNote>,
    availableLabels: List<String>,
    onAddCustomLabel: (String) -> List<String>,
    onApplyLabels: (assignedLabels: Set<String>, removedLabels: Set<String>) -> Unit,
    onDismiss: () -> Unit
) {
    val palette = currentKeepPalette()
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    var localLabels by remember(availableLabels) { mutableStateOf(availableLabels) }
    var newLabelInput by remember { mutableStateOf("") }

    val allKnownLabels = remember(localLabels, selectedNotes) {
        (localLabels + selectedNotes.flatMap { it.tags }).distinct()
    }
    val initialChecked = remember(selectedNotes, allKnownLabels) {
        allKnownLabels.associateWith { lbl ->
            selectedNotes.isNotEmpty() && selectedNotes.all { lbl in it.tags }
        }
    }
    val checkedMap = remember(selectedNotes) {
        mutableStateMapOf<String, Boolean>().apply { putAll(initialChecked) }
    }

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
                .padding(horizontal = 20.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(
                    imageVector = Icons.AutoMirrored.Rounded.Label,
                    contentDescription = null,
                    tint = palette.primary
                )
                Text(
                    text = "为所选 ${selectedNotes.size} 篇记事分配标签",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    color = palette.textPrimary
                )
            }

            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                OutlinedTextField(
                    value = newLabelInput,
                    onValueChange = { newLabelInput = it.replace("#", "") },
                    label = { Text("新建并勾选标签") },
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
                FilledTonalButton(
                    onClick = {
                        val clean = newLabelInput.trim()
                        if (clean.isNotEmpty()) {
                            localLabels = onAddCustomLabel(clean)
                            checkedMap[clean] = true
                            newLabelInput = ""
                        }
                    }
                ) {
                    Text("添加")
                }
            }

            HorizontalDivider(color = palette.divider)

            if (allKnownLabels.isEmpty()) {
                Text(
                    text = "暂无可选标签，请在上方输入创建",
                    style = MaterialTheme.typography.bodySmall,
                    color = palette.textMuted
                )
            } else {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    allKnownLabels.forEach { label ->
                        val isChecked = checkedMap[label] == true
                        val partial = !isChecked && selectedNotes.any { label in it.tags }
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = if (isChecked) palette.primaryContainer.copy(alpha = 0.4f) else palette.surfaceVariant,
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { checkedMap[label] = !isChecked }
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 10.dp, vertical = 4.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Checkbox(
                                    checked = isChecked,
                                    onCheckedChange = { checkedMap[label] = it }
                                )
                                Spacer(modifier = Modifier.width(6.dp))
                                Text(
                                    text = label,
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = palette.textPrimary,
                                    modifier = Modifier.weight(1f)
                                )
                                if (partial) {
                                    Text(
                                        text = "部分已选",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = palette.textMuted
                                    )
                                }
                            }
                        }
                    }
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedButton(
                    onClick = onDismiss,
                    modifier = Modifier.weight(1f)
                ) {
                    Text("取消")
                }
                Button(
                    onClick = {
                        val toAssign = checkedMap.filterValues { it }.keys.toSet()
                        val toRemove = allKnownLabels.filter { lbl ->
                            checkedMap[lbl] == false && selectedNotes.any { lbl in it.tags }
                        }.toSet()
                        onApplyLabels(toAssign, toRemove)
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Text("应用标签")
                }
            }
            Spacer(modifier = Modifier.height(8.dp))
        }
    }
}
