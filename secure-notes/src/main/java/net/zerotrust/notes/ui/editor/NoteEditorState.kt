package net.zerotrust.notes.ui.editor

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.text.TextRange
import androidx.compose.ui.text.input.TextFieldValue
import net.zerotrust.notes.ChecklistItem
import net.zerotrust.notes.SecureNote
import net.zerotrust.notes.NoteAttachment
import kotlin.collections.ArrayDeque

data class EditorHistorySnapshot(
    val title: String,
    val contentText: String,
    val isChecklist: Boolean,
    val checklistItems: List<ChecklistItem>
)

/**
 * 记事编辑器统一状态机（纯状态与历史栈管理，支持 JVM 单测）：
 * 1. 以单一 `TextFieldValue` (`contentField`) 作为正文真源，仅光标/选区变化绝不标记脏状态；
 * 2. 维护有界撤销/重做栈 (`maxHistory = 50`)；
 * 3. 精确计算 `hasUnsavedChanges`：仅当实际内容或元数据相对 `baselineNote` 发生变化时为 `true`，
 *    只读浏览、切换预览或撤销回基线后退出编辑器严禁触发无意义磁盘加密重写。
 */
class NoteEditorState(
    initialNote: SecureNote,
    private val maxHistory: Int = 50
) {
    private var baselineNote: SecureNote = normalizeBaseline(initialNote)

    var title by mutableStateOf(baselineNote.title)
        private set

    var contentField by mutableStateOf(
        TextFieldValue(
            text = baselineNote.content,
            selection = TextRange(baselineNote.content.length)
        )
    )
        private set

    var colorKey by mutableStateOf(baselineNote.colorKey)
        private set

    var isPinned by mutableStateOf(baselineNote.isPinned)
        private set

    var isArchived by mutableStateOf(baselineNote.isArchived)
        private set

    var isLocked by mutableStateOf(baselineNote.isLocked)
        private set

    var tags by mutableStateOf(baselineNote.tags)
        private set

    var isChecklist by mutableStateOf(baselineNote.isChecklist)
        private set

    var checklistItems by mutableStateOf(baselineNote.checklistItems)
        private set

    var attachments by mutableStateOf(baselineNote.attachments)
        private set

    var expiresAt by mutableLongStateOf(baselineNote.expiresAt)
        private set

    fun changeExpiry(deadline: Long) {
        expiresAt = deadline.coerceAtLeast(0L)
    }

    fun addImage(image: NoteAttachment) {
        require(attachments.size < NoteAttachment.MAX_COUNT)
        attachments = attachments + image
    }

    fun removeImage(id: String) {
        attachments = attachments.filterNot { it.id == id }
    }

    var isPreviewMode by mutableStateOf(false)
    var showCheckedItems by mutableStateOf(true)
    var showDetailedStats by mutableStateOf(false)
    var pendingFocusItemId by mutableStateOf<String?>(null)
    var lastSavedAt by mutableLongStateOf(baselineNote.updatedAt)
        private set

    private val undoStack = ArrayDeque<EditorHistorySnapshot>()
    private val redoStack = ArrayDeque<EditorHistorySnapshot>()

    var canUndo by mutableStateOf(false)
        private set

    var canRedo by mutableStateOf(false)
        private set

    private var currentHistorySnapshot: EditorHistorySnapshot = captureHistorySnapshot()

    val resolvedContentText: String
        get() = if (isChecklist) SecureNote.checklistToContent(checklistItems) else contentField.text

    val hasUnsavedChanges: Boolean
        get() = title != baselineNote.title ||
            resolvedContentText != baselineNote.content ||
            colorKey != baselineNote.colorKey ||
            isPinned != baselineNote.isPinned ||
            isArchived != baselineNote.isArchived ||
            isLocked != baselineNote.isLocked ||
            tags != baselineNote.tags ||
            attachments != baselineNote.attachments ||
            expiresAt != baselineNote.expiresAt ||
            isChecklist != baselineNote.isChecklist ||
            checklistItems != baselineNote.checklistItems

    fun onTitleChange(newTitle: String) {
        if (newTitle == title) return
        title = newTitle
        pushHistoryIfChanged()
    }

    fun onContentFieldChange(newValue: TextFieldValue) {
        val textChanged = newValue.text != contentField.text
        contentField = newValue
        if (textChanged) {
            pushHistoryIfChanged()
        }
    }

    fun updateColorKey(newColorKey: String) {
        colorKey = newColorKey
    }

    fun togglePinned() {
        isPinned = !isPinned
    }

    fun toggleArchived() {
        isArchived = !isArchived
    }

    fun setLockedState(locked: Boolean) {
        isLocked = locked
    }

    fun toggleTag(tag: String) {
        tags = if (tag in tags) tags - tag else tags + tag
    }

    fun addTagIfAbsent(tag: String) {
        val clean = tag.replace("#", "").trim()
        if (clean.isNotEmpty() && clean !in tags) {
            tags = tags + clean
        }
    }

    fun removeTag(tag: String) {
        tags = tags - tag
    }

    fun toggleChecklistMode() {
        if (!isChecklist) {
            checklistItems = SecureNote.linesToChecklist(contentField.text)
            isChecklist = true
        } else {
            val text = SecureNote.checklistToContent(checklistItems)
            contentField = TextFieldValue(text, TextRange(text.length))
            isChecklist = false
        }
        pushHistoryIfChanged()
    }

    fun toggleChecklistItem(itemId: String, checked: Boolean) {
        checklistItems = checklistItems.map { if (it.id == itemId) it.copy(isChecked = checked) else it }
        pushHistoryIfChanged()
    }

    fun updateChecklistItemText(itemId: String, newText: String) {
        if (newText.contains("\n")) {
            val parts = newText.split("\n")
            val firstLine = parts.first()
            val restLine = parts.drop(1).joinToString(" ")
            val mutable = checklistItems.toMutableList()
            val idx = mutable.indexOfFirst { it.id == itemId }
            if (idx >= 0) {
                val newItem = ChecklistItem(text = restLine, isChecked = false)
                mutable[idx] = mutable[idx].copy(text = firstLine)
                mutable.add(idx + 1, newItem)
                pendingFocusItemId = newItem.id
                checklistItems = mutable
            }
        } else {
            checklistItems = checklistItems.map { if (it.id == itemId) it.copy(text = newText) else it }
        }
        pushHistoryIfChanged()
    }

    fun deleteChecklistItem(itemId: String) {
        val next = checklistItems.filterNot { it.id == itemId }
        checklistItems = next.ifEmpty {
            val fallback = ChecklistItem(text = "", isChecked = false)
            pendingFocusItemId = fallback.id
            listOf(fallback)
        }
        pushHistoryIfChanged()
    }

    fun addChecklistItemBelow(anchorId: String? = null) {
        val newItem = ChecklistItem(text = "", isChecked = false)
        pendingFocusItemId = newItem.id
        if (anchorId == null) {
            checklistItems = checklistItems + newItem
        } else {
            val mutable = checklistItems.toMutableList()
            val idx = mutable.indexOfFirst { it.id == anchorId }
            if (idx >= 0) mutable.add(idx + 1, newItem) else mutable.add(newItem)
            checklistItems = mutable
        }
        pushHistoryIfChanged()
    }

    fun clearCheckedItems() {
        val remaining = checklistItems.filterNot { it.isChecked }
        checklistItems = remaining.ifEmpty { listOf(ChecklistItem(text = "", isChecked = false)) }
        pushHistoryIfChanged()
    }

    fun moveUncheckedItemRelative(itemId: String, stepDelta: Int) {
        val uncheckedIndices = checklistItems.indices.filter { !checklistItems[it].isChecked }
        val pos = uncheckedIndices.indexOfFirst { checklistItems[it].id == itemId }
        if (pos < 0) return
        val targetPos = pos + stepDelta
        if (targetPos !in uncheckedIndices.indices) return
        val idxA = uncheckedIndices[pos]
        val idxB = uncheckedIndices[targetPos]
        val mutable = checklistItems.toMutableList()
        val tmp = mutable[idxA]
        mutable[idxA] = mutable[idxB]
        mutable[idxB] = tmp
        checklistItems = mutable
        pushHistoryIfChanged()
    }

    fun applyMarkdownWrap(prefix: String, suffix: String) {
        if (isChecklist) return
        val text = contentField.text
        val start = contentField.selection.min
        val end = contentField.selection.max
        contentField = if (start != end) {
            val selected = text.substring(start, end)
            val newText = text.substring(0, start) + prefix + selected + suffix + text.substring(end)
            TextFieldValue(newText, TextRange(start + prefix.length, end + prefix.length))
        } else {
            val newText = text.substring(0, start) + prefix + suffix + text.substring(start)
            TextFieldValue(newText, TextRange(start + prefix.length))
        }
        pushHistoryIfChanged()
    }

    fun applyLinePrefix(prefix: String) {
        if (isChecklist) return
        val text = contentField.text
        val cursor = contentField.selection.min
        val lineStart = text.lastIndexOf('\n', cursor - 1) + 1
        val newText = text.substring(0, lineStart) + prefix + text.substring(lineStart)
        contentField = TextFieldValue(newText, TextRange(cursor + prefix.length))
        pushHistoryIfChanged()
    }

    fun applyInsertText(insert: String) {
        if (isChecklist) return
        val text = contentField.text
        val start = contentField.selection.min
        val end = contentField.selection.max
        val newText = text.substring(0, start) + insert + text.substring(end)
        contentField = TextFieldValue(newText, TextRange(start + insert.length))
        pushHistoryIfChanged()
    }

    fun insertCredentialTemplate() {
        val tpl = "\n平台服务：\n登录账号：\n应急恢复码：\n1. \n2. "
        if (isChecklist) {
            checklistItems = checklistItems + listOf(
                ChecklistItem(text = "平台服务："),
                ChecklistItem(text = "登录账号："),
                ChecklistItem(text = "恢复码 1：")
            )
        } else {
            val nextText = (contentField.text + tpl).trimStart()
            contentField = TextFieldValue(nextText, TextRange(nextText.length))
        }
        pushHistoryIfChanged()
    }

    fun insertCodeBlock() {
        if (isChecklist) toggleChecklistMode()
        val nextText = if (contentField.text.isBlank()) "```bash\n\n```" else "${contentField.text}\n```bash\n\n```"
        val cursorPos = (nextText.length - 4).coerceIn(0, nextText.length)
        contentField = TextFieldValue(nextText, TextRange(cursorPos))
        pushHistoryIfChanged()
    }

    fun undo(): Boolean {
        if (undoStack.isEmpty()) return false
        redoStack.addLast(currentHistorySnapshot)
        val prev = undoStack.removeLast()
        applyHistorySnapshot(prev)
        return true
    }

    fun redo(): Boolean {
        if (redoStack.isEmpty()) return false
        undoStack.addLast(currentHistorySnapshot)
        val next = redoStack.removeLast()
        applyHistorySnapshot(next)
        return true
    }

    fun buildSnapshot(nowMs: Long = System.currentTimeMillis()): SecureNote {
        val dirty = hasUnsavedChanges
        return baselineNote.copy(
            title = title,
            content = resolvedContentText,
            colorKey = colorKey,
            isPinned = isPinned,
            isArchived = isArchived,
            isLocked = isLocked,
            tags = tags,
            attachments = attachments,
            expiresAt = expiresAt,
            isChecklist = isChecklist,
            checklistItems = checklistItems,
            updatedAt = if (dirty) nowMs else baselineNote.updatedAt
        )
    }

    fun markSaved(savedSnapshot: SecureNote) {
        baselineNote = normalizeBaseline(savedSnapshot)
        lastSavedAt = baselineNote.updatedAt
    }

    private fun captureHistorySnapshot() = EditorHistorySnapshot(
        title = title,
        contentText = contentField.text,
        isChecklist = isChecklist,
        checklistItems = checklistItems
    )

    private fun pushHistoryIfChanged() {
        val next = captureHistorySnapshot()
        if (next == currentHistorySnapshot) return
        undoStack.addLast(currentHistorySnapshot)
        if (undoStack.size > maxHistory) undoStack.removeFirst()
        redoStack.clear()
        currentHistorySnapshot = next
        canUndo = undoStack.isNotEmpty()
        canRedo = redoStack.isNotEmpty()
    }

    private fun applyHistorySnapshot(snap: EditorHistorySnapshot) {
        title = snap.title
        contentField = TextFieldValue(snap.contentText, TextRange(snap.contentText.length))
        isChecklist = snap.isChecklist
        checklistItems = snap.checklistItems
        currentHistorySnapshot = snap
        canUndo = undoStack.isNotEmpty()
        canRedo = redoStack.isNotEmpty()
    }

    companion object {
        private fun normalizeBaseline(note: SecureNote): SecureNote {
            val normalizedChecklist = if (note.isChecklist && note.checklistItems.isEmpty()) {
                SecureNote.linesToChecklist(note.content)
            } else {
                note.checklistItems
            }
            val normalizedContent = if (note.isChecklist) {
                SecureNote.checklistToContent(normalizedChecklist)
            } else {
                note.content
            }
            return note.copy(content = normalizedContent, checklistItems = normalizedChecklist)
        }
    }
}
