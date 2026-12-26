package net.zerotrust.notes.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import net.zerotrust.notes.NotePrivacyPolicy
import net.zerotrust.notes.currentKeepPalette
import net.zerotrust.notes.sync.DeletedNotesRecoverySession
import net.zerotrust.ui.components.HardenSensitiveWindow

@Composable
internal fun DeletedNotesRecoveryDialog(
    session: DeletedNotesRecoverySession,
    sessionUnlockedNoteIds: Set<String>,
    onDismiss: () -> Unit,
    onConfirm: (Set<String>) -> Unit
) {
    val palette = currentKeepPalette()
    val checkedIds = remember(session) { mutableStateMapOf<String, Boolean>() }
    val selectedRestoreIds = checkedIds.filterValues { it }.keys.toSet()

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = palette.surface,
        title = {
            HardenSensitiveWindow()
            Text(
                text = "发现历史快照中的已删记事",
                fontWeight = FontWeight.Medium,
                color = palette.textPrimary,
                fontSize = 17.sp
            )
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(max = 360.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Text(
                    text = "以下全部 ${session.deletedCandidates.size} 篇记事曾在本地彻底删除。勾选希望找回的记事：",
                    fontSize = 12.5.sp,
                    color = palette.textSecondary
                )
                session.deletedCandidates.forEach { deletedNote ->
                    val checked = checkedIds[deletedNote.id] == true
                    val safeTitle = NotePrivacyPolicy.displayTitleForListOrPreview(deletedNote, sessionUnlockedNoteIds)
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { checkedIds[deletedNote.id] = !checked }
                    ) {
                        Checkbox(
                            checked = checked,
                            onCheckedChange = { checkedIds[deletedNote.id] = it }
                        )
                        Text(text = safeTitle, fontSize = 13.sp, color = palette.textPrimary, maxLines = 1)
                    }
                }
            }
        },
        confirmButton = {
            Button(onClick = { onConfirm(selectedRestoreIds) }) {
                Text(if (selectedRestoreIds.isEmpty()) "忽略已删并合并" else "恢复勾选 (${selectedRestoreIds.size})")
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("取消") } }
    )
}

@Composable
internal fun SingleNoteEncryptExportDialog(
    onDismiss: () -> Unit,
    onConfirmPassphrase: (CharArray) -> Unit
) {
    val palette = currentKeepPalette()
    var passInput by remember { mutableStateOf("") }
    var confirmPassInput by remember { mutableStateOf("") }
    var showPass by remember { mutableStateOf(false) }
    var errorMsg by remember { mutableStateOf<String?>(null) }

    DisposableEffect(Unit) {
        onDispose { passInput = ""; confirmPassInput = "" }
    }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = palette.surface,
        title = {
            HardenSensitiveWindow()
            Text("导出加密单篇备份 (.ztnote)", fontWeight = FontWeight.Bold)
        },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .imePadding(),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = "请为此单篇 .ztnote 备份设置独立加密口令（至少 6 位），后续导入时可自动引导口令解密。",
                    fontSize = 13.sp,
                    color = palette.textSecondary
                )
                OutlinedTextField(
                    value = passInput,
                    onValueChange = { passInput = it; errorMsg = null },
                    label = { Text("独立加密口令") },
                    singleLine = true,
                    visualTransformation = if (showPass) VisualTransformation.None else PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        autoCorrectEnabled = false
                    ),
                    trailingIcon = {
                        IconButton(onClick = { showPass = !showPass }) {
                            Icon(
                                imageVector = if (showPass) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                                contentDescription = if (showPass) "隐藏口令" else "显示口令"
                            )
                        }
                    },
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = confirmPassInput,
                    onValueChange = { confirmPassInput = it; errorMsg = null },
                    label = { Text("确认加密口令") },
                    singleLine = true,
                    visualTransformation = if (showPass) VisualTransformation.None else PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        autoCorrectEnabled = false
                    ),
                    modifier = Modifier.fillMaxWidth()
                )
                errorMsg?.let { Text(it, color = palette.danger, fontSize = 12.sp) }
            }
        },
        confirmButton = {
            Button(onClick = {
                when {
                    passInput.length < 6 -> errorMsg = "口令长度至少需要 6 位字符"
                    passInput != confirmPassInput -> errorMsg = "两次输入的口令不一致"
                    else -> {
                        val chars = passInput.toCharArray()
                        passInput = ""
                        confirmPassInput = ""
                        onConfirmPassphrase(chars)
                    }
                }
            }) { Text("选择保存位置") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("取消") } }
    )
}
