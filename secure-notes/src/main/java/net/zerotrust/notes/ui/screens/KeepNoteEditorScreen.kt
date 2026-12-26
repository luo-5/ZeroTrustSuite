package net.zerotrust.notes.ui.screens

import net.zerotrust.ui.components.HardenSensitiveWindow
import android.content.Intent
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.defaultMinSize
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.Edit
import androidx.compose.material.icons.rounded.Lock
import androidx.compose.material.icons.rounded.LockOpen
import androidx.compose.material.icons.rounded.MoreVert
import androidx.compose.material.icons.rounded.PushPin
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.IconButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.delay
import net.zerotrust.crypto.SecureClipboard
import net.zerotrust.notes.KeepNoteColor
import net.zerotrust.notes.MarkdownViewer
import net.zerotrust.notes.SecureNote
import net.zerotrust.notes.currentKeepPalette
import net.zerotrust.notes.ui.editor.EditorBottomToolbar
import net.zerotrust.notes.ui.editor.EditorColorAndLabelSheet
import net.zerotrust.notes.ui.editor.EditorInsertToolsSheet
import net.zerotrust.notes.ui.editor.EditorMoreActionsSheet
import net.zerotrust.notes.ui.editor.EditorTagsRow
import net.zerotrust.notes.ui.editor.KeepChecklistEditorSection
import net.zerotrust.notes.ui.editor.NoteEditorState
import net.zerotrust.ui.security.ReAuthAction
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun KeepNoteEditorScreen(
    note: SecureNote,
    isNewNote: Boolean,
    allLabels: List<String>,
    onAddCustomLabel: (String) -> List<String>,
    privateAccess: Boolean,
    checkImageBudget: suspend (SecureNote) -> Unit,
    onCommitChanges: (SecureNote, Boolean, Boolean, (String?) -> Unit) -> Unit,
    onDirtyDraftChanged: (SecureNote?) -> Unit,
    onMoveToTrash: (SecureNote) -> Unit,
    onDuplicateNote: (SecureNote) -> Unit,
    onRequestMarkdownExport: (SecureNote) -> Unit,
    onRequestZtnoteExport: (SecureNote) -> Unit,
    onRequestPrivacyReAuth: (ReAuthAction, onVerified: () -> Unit) -> Unit
) {
    HardenSensitiveWindow()
    val context = LocalContext.current
    val palette = currentKeepPalette()
    val editorState = remember(note.id) { NoteEditorState(note) }
    var saveError by remember(note.id) { mutableStateOf<String?>(null) }
    var hasExited by remember(note.id) { mutableStateOf(false) }
    val bodyFocusRequester = remember { FocusRequester() }

    LaunchedEffect(note.id, isNewNote) {
        if (isNewNote && note.isEffectivelyBlank() && !editorState.isChecklist) {
            delay(80L)
            runCatching { bodyFocusRequester.requestFocus() }
        }
    }

    var showColorAndLabelSheet by remember { mutableStateOf(false) }
    var showInsertToolsSheet by remember { mutableStateOf(false) }
    var showMoreActionsSheet by remember { mutableStateOf(false) }

    val keepColor = remember(editorState.colorKey) { KeepNoteColor.fromKey(editorState.colorKey) }
    val animatedBgColor by animateColorAsState(
        targetValue = keepColor.resolveBackground(palette),
        animationSpec = tween(durationMillis = 200),
        label = "editorBgColor"
    )

    fun saveAndExit() {
        if (hasExited) return
        hasExited = true
        val dirty = editorState.hasUnsavedChanges
        val snap = editorState.buildSnapshot()
        onCommitChanges(snap, dirty, true) { error ->
            if (error != null) {
                hasExited = false
                saveError = error
                Toast.makeText(context, error, Toast.LENGTH_LONG).show()
            }
        }
    }

    fun runExportProtected(actionIfLocked: () -> Unit) {
        if (editorState.isLocked) {
            onRequestPrivacyReAuth(ReAuthAction.SHARE_PRIVATE_NOTE, actionIfLocked)
        } else {
            actionIfLocked()
        }
    }

    BackHandler { saveAndExit() }

    LaunchedEffect(
        editorState.title,
        editorState.contentField.text,
        editorState.isChecklist,
        editorState.checklistItems,
        editorState.colorKey,
        editorState.isPinned,
        editorState.isArchived,
        editorState.isLocked,
        editorState.tags,
        editorState.attachments,
        editorState.expiresAt
    ) {
        if (hasExited) return@LaunchedEffect
        val dirty = editorState.hasUnsavedChanges
        if (!dirty) {
            onDirtyDraftChanged(null)
            return@LaunchedEffect
        }
        val snap = editorState.buildSnapshot()
        onDirtyDraftChanged(snap)
        delay(450L)
        if (!hasExited && editorState.hasUnsavedChanges) {
            val fresh = editorState.buildSnapshot()
            onCommitChanges(fresh, true, false) { error ->
                saveError = error
                if (error == null) {
                    editorState.markSaved(fresh)
                    if (!editorState.hasUnsavedChanges) onDirtyDraftChanged(null)
                }
            }
        }
    }

    val formattedTime = remember(editorState.lastSavedAt) {
        SimpleDateFormat("HH:mm", Locale.getDefault()).format(Date(editorState.lastSavedAt))
    }
    val resolvedText = editorState.resolvedContentText
    val statsText = remember(resolvedText, formattedTime, editorState.showDetailedStats) {
        if (editorState.showDetailedStats && resolvedText.isNotEmpty()) {
            val words = if (resolvedText.isBlank()) 0 else resolvedText.trim().split("\\s+".toRegex()).size
            val lines = resolvedText.lines().size
            "$words 词 · ${resolvedText.length} 字 · $lines 行"
        } else {
            "编辑于 $formattedTime"
        }
    }

    Scaffold(
        containerColor = animatedBgColor,
        topBar = {
            TopAppBar(
                navigationIcon = {
                    IconButton(onClick = { saveAndExit() }) {
                        Icon(Icons.AutoMirrored.Rounded.ArrowBack, contentDescription = "返回", tint = palette.textPrimary)
                    }
                },
                title = {},
                actions = {
                    IconButton(onClick = { editorState.togglePinned() }) {
                        Icon(
                            imageVector = Icons.Rounded.PushPin,
                            contentDescription = "置顶",
                            tint = if (editorState.isPinned) palette.primary else palette.textSecondary
                        )
                    }
                    IconButton(onClick = {
                        if (editorState.isLocked) {
                            onRequestPrivacyReAuth(ReAuthAction.UNLOCK_PRIVATE_NOTE) {
                                editorState.setLockedState(false)
                                Toast.makeText(context, "已解除私密锁", Toast.LENGTH_SHORT).show()
                            }
                        } else {
                            editorState.setLockedState(true)
                            Toast.makeText(context, "已开启私密锁", Toast.LENGTH_SHORT).show()
                        }
                    }) {
                        Icon(
                            imageVector = if (editorState.isLocked) Icons.Rounded.Lock else Icons.Rounded.LockOpen,
                            contentDescription = "加锁或解锁",
                            tint = if (editorState.isLocked) palette.primary else palette.textSecondary
                        )
                    }
                    IconButton(onClick = { editorState.isPreviewMode = !editorState.isPreviewMode }) {
                        Icon(
                            imageVector = if (editorState.isPreviewMode) Icons.Rounded.Edit else Icons.Rounded.Visibility,
                            contentDescription = if (editorState.isPreviewMode) "切回编辑模式" else "Markdown 预览",
                            tint = if (editorState.isPreviewMode) palette.primary else palette.textSecondary
                        )
                    }
                    IconButton(onClick = { showMoreActionsSheet = true }) {
                        Icon(Icons.Rounded.MoreVert, contentDescription = "更多操作", tint = palette.textSecondary)
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = Color.Transparent)
            )
        },
        bottomBar = {
            EditorBottomToolbar(
                editorState = editorState,
                backgroundColor = animatedBgColor,
                statsText = statsText,
                onOpenInsertSheet = { showInsertToolsSheet = true },
                onOpenColorAndLabelSheet = { showColorAndLabelSheet = true }
            )
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 6.dp)
        ) {
            saveError?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            if (!editorState.isLocked || privateAccess) {
                net.zerotrust.notes.ui.components.NoteExpiryChip(editorState.expiresAt, palette)
                net.zerotrust.notes.ui.editor.EditorAttachments(editorState, checkImageBudget) { id ->
                    onRequestPrivacyReAuth(ReAuthAction.PERMANENT_DELETE) { editorState.removeImage(id) }
                }
            }
            if (editorState.isPreviewMode) {
                if (editorState.title.isNotBlank()) {
                    Text(
                        text = editorState.title,
                        fontSize = 22.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = palette.textPrimary,
                        modifier = Modifier.padding(vertical = 8.dp)
                    )
                }
                if (resolvedText.isBlank()) {
                    Text(
                        text = "暂无正文内容可预览",
                        fontSize = 15.sp,
                        color = palette.textMuted,
                        modifier = Modifier.padding(vertical = 12.dp)
                    )
                } else {
                    MarkdownViewer(markdownText = resolvedText)
                }
            } else {
                BasicTextField(
                    value = editorState.title,
                    onValueChange = { editorState.onTitleChange(it) },
                    textStyle = TextStyle(fontSize = 22.sp, fontWeight = FontWeight.Normal, color = palette.textPrimary, lineHeight = 28.sp),
                    cursorBrush = SolidColor(palette.primary),
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 8.dp),
                    decorationBox = { innerTextField ->
                        if (editorState.title.isEmpty()) {
                            Text(text = "标题", fontSize = 22.sp, color = palette.textMuted)
                        }
                        innerTextField()
                    }
                )
                Spacer(modifier = Modifier.height(6.dp))
                if (editorState.isChecklist) {
                    KeepChecklistEditorSection(editorState = editorState)
                } else {
                    BasicTextField(
                        value = editorState.contentField,
                        onValueChange = { editorState.onContentFieldChange(it) },
                        textStyle = TextStyle(fontSize = 16.sp, color = palette.textPrimary, lineHeight = 24.sp),
                        cursorBrush = SolidColor(palette.primary),
                        modifier = Modifier
                            .fillMaxWidth()
                            .defaultMinSize(minHeight = 240.dp)
                            .focusRequester(bodyFocusRequester)
                            .padding(vertical = 4.dp),
                        decorationBox = { innerTextField ->
                            if (editorState.contentField.text.isEmpty()) {
                                Text(text = "记事", fontSize = 16.sp, color = palette.textMuted)
                            }
                            innerTextField()
                        }
                    )
                }
            }

            EditorTagsRow(editorState = editorState, palette = palette)
            Spacer(modifier = Modifier.height(48.dp))
        }
    }

    if (showColorAndLabelSheet) {
        EditorColorAndLabelSheet(
            editorState = editorState,
            availableLabels = allLabels,
            onAddCustomLabel = onAddCustomLabel,
            onDismiss = { showColorAndLabelSheet = false }
        )
    }

    if (showInsertToolsSheet) {
        EditorInsertToolsSheet(
            editorState = editorState,
            onDismiss = { showInsertToolsSheet = false }
        )
    }

    if (showMoreActionsSheet) {
        EditorMoreActionsSheet(
            editorState = editorState,
            palette = palette,
            onDismiss = { showMoreActionsSheet = false },
            onChangeExpiry = { preset ->
                onRequestPrivacyReAuth(ReAuthAction.CHANGE_NOTE_EXPIRY) {
                    editorState.changeExpiry(preset.deadline(System.currentTimeMillis()))
                }
            },
            onToggleArchive = {
                editorState.toggleArchived()
                Toast.makeText(context, if (editorState.isArchived) "已归档" else "已取消归档", Toast.LENGTH_SHORT).show()
            },
            onMoveToTrash = { hasExited = true; onMoveToTrash(editorState.buildSnapshot()) },
            onDuplicate = { onDuplicateNote(editorState.buildSnapshot()) },
            onCopyAll = {
                val snap = editorState.buildSnapshot()
                runExportProtected {
                    SecureClipboard.copySensitiveText(context, "记事", snap.resolvedPlainText(), 30)
                    Toast.makeText(context, "已复制全文 (30秒后自动清除)", Toast.LENGTH_SHORT).show()
                }
            },
            onShare = {
                val snap = editorState.buildSnapshot()
                onRequestPrivacyReAuth(ReAuthAction.EXPORT_PLAIN_NOTE) {
                    val shareIntent = Intent(Intent.ACTION_SEND).apply {
                        type = "text/plain"
                        putExtra(Intent.EXTRA_SUBJECT, snap.title.ifBlank { "私密记事" })
                        val body = if (snap.title.isNotBlank()) "# ${snap.title}\n\n${snap.resolvedPlainText()}" else snap.resolvedPlainText()
                        putExtra(Intent.EXTRA_TEXT, body)
                    }
                    context.startActivity(Intent.createChooser(shareIntent, "分享记事"))
                }
            },
            onExportMd = {
                val snap = editorState.buildSnapshot()
                onRequestPrivacyReAuth(ReAuthAction.EXPORT_PLAIN_NOTE) { onRequestMarkdownExport(snap) }
            },
            onExportZtnote = {
                val snap = editorState.buildSnapshot()
                onRequestPrivacyReAuth(ReAuthAction.EXPORT_ENCRYPTED_BACKUP) { onRequestZtnoteExport(snap) }
            },
            onOpenLabels = { showColorAndLabelSheet = true }
        )
    }
}
