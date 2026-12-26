package net.zerotrust.notes.ui

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import net.zerotrust.notes.KeepDrawerSection
import net.zerotrust.notes.NotePrivacyPolicy
import net.zerotrust.notes.SecureNote
import net.zerotrust.notes.currentKeepPalette
import net.zerotrust.notes.ui.components.KeepColorPaletteSelector
import net.zerotrust.notes.ui.dialogs.BatchLabelAssignSheet
import net.zerotrust.ui.components.HardenSensitiveWindow
import net.zerotrust.ui.security.PassphraseInputSheet
import net.zerotrust.ui.security.ReAuthAction
import net.zerotrust.ui.security.SecretInputMode

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun NotesSheetsHost(
    uiState: NotesUiState,
    viewModel: NotesViewModel,
    requireReAuth: (ReAuthAction, () -> Unit) -> Unit,
    onLaunchSingleNoteExport: (snapshot: SecureNote, passphraseChars: CharArray) -> Unit
) {
    val palette = currentKeepPalette()

    when (val sheet = uiState.activeSheet) {
        NotesSheet.None -> Unit

        NotesSheet.BatchColorPicker -> {
            ModalBottomSheet(onDismissRequest = viewModel::dismissSheet, containerColor = palette.surface) {
                HardenSensitiveWindow()
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .verticalScroll(rememberScrollState())
                        .navigationBarsPadding()
                        .padding(horizontal = 20.dp, vertical = 12.dp)
                ) {
                    Text(
                        text = "修改所选便签颜色",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.Medium,
                        color = palette.textSecondary,
                        modifier = Modifier.padding(bottom = 14.dp)
                    )
                    KeepColorPaletteSelector(
                        selectedColorKey = "DEFAULT",
                        onSelectColor = { chosenKey ->
                            val targets = uiState.selectedNoteIds
                            viewModel.mutateNotes { list ->
                                list.map { n ->
                                    if (n.id in targets) n.copy(colorKey = chosenKey, updatedAt = System.currentTimeMillis()) else n
                                }
                            }
                            viewModel.dismissSheet()
                        }
                    )
                    Spacer(modifier = Modifier.height(16.dp))
                }
            }
        }

        NotesSheet.BatchLabelAssign -> {
            val selectedNotes = remember(uiState.notes, uiState.selectedNoteIds) {
                uiState.notes.filter { it.id in uiState.selectedNoteIds }
            }
            val visibleLabels = remember(uiState.notes, uiState.customLabels, uiState.sessionUnlockedNoteIds) {
                NotePrivacyPolicy.visibleDrawerLabels(uiState.notes, uiState.customLabels, uiState.sessionUnlockedNoteIds)
            }
            BatchLabelAssignSheet(
                selectedNotes = selectedNotes,
                availableLabels = visibleLabels,
                onAddCustomLabel = { tag ->
                    val next = viewModel.addCustomLabel(tag)
                    NotePrivacyPolicy.visibleDrawerLabels(
                        notes = uiState.notes,
                        customLabels = next,
                        sessionUnlockedIds = uiState.sessionUnlockedNoteIds
                    )
                },
                onApplyLabels = { assigned, removed ->
                    val targets = uiState.selectedNoteIds
                    viewModel.mutateNotes("已更新所选便签标签") { list ->
                        list.map { n ->
                            if (n.id in targets) {
                                val nextTags = (n.tags - removed + assigned).distinct()
                                n.copy(tags = nextTags, updatedAt = System.currentTimeMillis())
                            } else n
                        }
                    }
                    viewModel.dismissSheet()
                },
                onDismiss = viewModel::dismissSheet
            )
        }

        NotesSheet.NewLabelDialog -> {
            var labelName by remember { mutableStateOf("") }
            AlertDialog(
                onDismissRequest = viewModel::dismissSheet,
                containerColor = palette.surface,
                title = {
                    HardenSensitiveWindow()
                    Text("新建标签", fontWeight = FontWeight.Medium, color = palette.textPrimary)
                },
                text = {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .verticalScroll(rememberScrollState())
                            .imePadding()
                    ) {
                        OutlinedTextField(
                            value = labelName,
                            onValueChange = { labelName = it.replace("#", "") },
                            label = { Text("标签名称") },
                            singleLine = true,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }
                },
                confirmButton = {
                    Button(onClick = {
                        val clean = labelName.trim()
                        if (clean.isNotEmpty()) {
                            viewModel.addCustomLabel(clean)
                            viewModel.selectSection(KeepDrawerSection.LABEL, clean)
                        }
                        viewModel.dismissSheet()
                    }) { Text("创建") }
                },
                dismissButton = { TextButton(onClick = viewModel::dismissSheet) { Text("取消") } }
            )
        }

        is NotesSheet.ConfirmPermanentDelete -> {
            AlertDialog(
                onDismissRequest = viewModel::dismissSheet,
                containerColor = palette.surface,
                title = {
                    HardenSensitiveWindow()
                    Text("确认彻底删除", fontWeight = FontWeight.Medium, color = palette.textPrimary)
                },
                text = {
                    Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                        Text(
                            text = "确定要永久删除所选的 ${sheet.targetIds.size} 条便签吗？删除后无法从本地回收站还原。",
                            fontSize = 13.5.sp,
                            color = palette.textSecondary
                        )
                    }
                },
                confirmButton = {
                    Button(
                        colors = ButtonDefaults.buttonColors(containerColor = palette.danger),
                        onClick = { requireReAuth(ReAuthAction.PERMANENT_DELETE) { viewModel.permanentlyDeleteNotes(sheet.targetIds) } }
                    ) { Text("彻底删除") }
                },
                dismissButton = { TextButton(onClick = viewModel::dismissSheet) { Text("取消") } }
            )
        }

        NotesSheet.ConfirmEmptyTrash -> {
            val trashedCount = uiState.notes.count { it.isTrashed }
            AlertDialog(
                onDismissRequest = viewModel::dismissSheet,
                containerColor = palette.surface,
                title = {
                    HardenSensitiveWindow()
                    Text("确认清空回收站", fontWeight = FontWeight.Medium, color = palette.textPrimary)
                },
                text = {
                    Column(modifier = Modifier.verticalScroll(rememberScrollState())) {
                        Text(
                            text = "确定要永久删除回收站中的全部 $trashedCount 条便签吗？此操作不可撤销。",
                            fontSize = 13.5.sp,
                            color = palette.textSecondary
                        )
                    }
                },
                confirmButton = {
                    Button(
                        colors = ButtonDefaults.buttonColors(containerColor = palette.danger),
                        onClick = { requireReAuth(ReAuthAction.PERMANENT_DELETE, viewModel::emptyTrash) }
                    ) { Text("确认清空") }
                },
                dismissButton = { TextButton(onClick = viewModel::dismissSheet) { Text("取消") } }
            )
        }

        is NotesSheet.ImportPassphrase -> {
            PassphraseInputSheet(
                title = "输入 .ztnote 独立导出口令",
                subtitle = "本机同步密钥未能解开此加密文件，请输入导出时设置的独立口令",
                mode = SecretInputMode.PASSPHRASE,
                minLength = 6,
                confirmLabel = "解密并导入",
                isBusy = sheet.isBusy,
                errorMessage = sheet.errorMessage,
                onDismiss = viewModel::dismissSheet,
                onSubmit = { passphraseChars ->
                    viewModel.submitImportPassphrase(sheet.rawEnvelopeText, passphraseChars)
                }
            )
        }

        is NotesSheet.DeletedNotesRecovery -> {
            DeletedNotesRecoveryDialog(
                session = sheet.session,
                sessionUnlockedNoteIds = uiState.sessionUnlockedNoteIds,
                onDismiss = viewModel::dismissSheet,
                onConfirm = { ids ->
                    requireReAuth(ReAuthAction.RESTORE_VAULT) { viewModel.applyDeletedNotesRecovery(sheet.session, ids) }
                }
            )
        }

        is NotesSheet.SingleNoteEncryptExport -> {
            SingleNoteEncryptExportDialog(
                onDismiss = viewModel::dismissSheet,
                onConfirmPassphrase = { passChars ->
                    viewModel.dismissSheet()
                    onLaunchSingleNoteExport(sheet.snapshot, passChars)
                }
            )
        }
    }
}
