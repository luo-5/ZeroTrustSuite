package net.zerotrust.notes

import androidx.compose.runtime.Immutable
import org.json.JSONArray
import org.json.JSONObject
import java.util.UUID

/**
 * Google Keep 风格交互式清单单项
 */
@Immutable
data class ChecklistItem(
    val id: String = UUID.randomUUID().toString(),
    val text: String = "",
    val isChecked: Boolean = false
) {
    fun toJson(): JSONObject {
        return JSONObject().apply {
            put("id", id)
            put("text", text)
            put("isChecked", isChecked)
        }
    }

    companion object {
        fun fromJson(json: JSONObject): ChecklistItem {
            return ChecklistItem(
                id = json.optString("id", UUID.randomUUID().toString()),
                text = json.optString("text", ""),
                isChecked = json.optBoolean("isChecked", false)
            )
        }
    }
}

/**
 * 零知识机密备忘实体类 (Zero-Knowledge Secure Note - Google Keep Edition)
 * 所有属性严格声明为不可变 val，满足 Compose @Immutable 稳定性契约。
 * 标题、正文、清单、配色、归档/回收站/私密锁与标签在落盘与网络传输时 100% 密文存储。
 */
@Immutable
data class SecureNote(
    val id: String = UUID.randomUUID().toString(),
    val title: String,
    val content: String,
    val category: String = "默认",
    val updatedAt: Long = System.currentTimeMillis(),
    val createdAt: Long = System.currentTimeMillis(),
    val isPinned: Boolean = false,
    val isFavorite: Boolean = false,
    val tags: List<String> = emptyList(),
    val colorKey: String = "DEFAULT",
    val isChecklist: Boolean = false,
    val checklistItems: List<ChecklistItem> = emptyList(),
    val isArchived: Boolean = false,
    val isTrashed: Boolean = false,
    val isLocked: Boolean = false,
    val trashedAt: Long = 0L,
    val attachments: List<NoteAttachment> = emptyList(),
    val expiresAt: Long = 0L
) {
    init {
        require(attachments.size <= NoteAttachment.MAX_COUNT) { "每篇记事最多添加 4 张图片" }
        require(attachments.distinctBy { it.id }.size == attachments.size) { "图片标识重复" }
    }

    /**
     * 判断便签是否完全为空（标题、正文、清单均为空）
     */
    fun isEffectivelyBlank(): Boolean {
        val hasTitle = title.isNotBlank()
        val hasContent = content.isNotBlank()
        val hasChecklist = checklistItems.any { it.text.isNotBlank() }
        return !hasTitle && !hasContent && !hasChecklist && attachments.isEmpty()
    }

    /**
     * 获取用于全文检索与复制的完整纯文本内容
     */
    fun resolvedPlainText(): String {
        return if (isChecklist && checklistItems.isNotEmpty()) {
            checklistToContent(checklistItems)
        } else {
            content
        }
    }

    fun toJson(): JSONObject {
        val syncedContent = if (isChecklist && checklistItems.isNotEmpty()) {
            checklistToContent(checklistItems)
        } else {
            content
        }
        return JSONObject().apply {
            put("id", id)
            put("title", title)
            put("content", syncedContent)
            put("category", category)
            put("updatedAt", updatedAt)
            put("createdAt", createdAt)
            put("isPinned", isPinned)
            put("isFavorite", isFavorite)
            put("colorKey", colorKey)
            put("isChecklist", isChecklist)
            put("isArchived", isArchived)
            put("isTrashed", isTrashed)
            put("isLocked", isLocked)
            put("trashedAt", trashedAt)
            if (expiresAt > 0) put("expiresAt", expiresAt)
            if (attachments.isNotEmpty()) put("attachments", NoteAttachment.serialize(attachments))

            val tagsArray = JSONArray()
            tags.forEach { tagsArray.put(it) }
            put("tags", tagsArray)

            val checklistArray = JSONArray()
            checklistItems.forEach { checklistArray.put(it.toJson()) }
            put("checklistItems", checklistArray)
        }
    }

    companion object {
        fun checklistToContent(items: List<ChecklistItem>): String {
            return items
                .filter { it.text.isNotBlank() }
                .joinToString("\n") { item ->
                    if (item.isChecked) "- [x] ${item.text}" else "- [ ] ${item.text}"
                }
        }

        fun linesToChecklist(rawContent: String): List<ChecklistItem> {
            if (rawContent.isBlank()) {
                return listOf(ChecklistItem(text = "", isChecked = false))
            }
            val parsed = rawContent.lines()
                .map { it.trim() }
                .filter { it.isNotEmpty() }
                .map { line ->
                    when {
                        line.startsWith("- [x] ", ignoreCase = true) || line.startsWith("* [x] ", ignoreCase = true) ->
                            ChecklistItem(text = line.substring(6).trim(), isChecked = true)
                        line.startsWith("- [ ] ") || line.startsWith("* [ ] ") ->
                            ChecklistItem(text = line.substring(6).trim(), isChecked = false)
                        line.startsWith("- ") || line.startsWith("* ") ->
                            ChecklistItem(text = line.substring(2).trim(), isChecked = false)
                        else ->
                            ChecklistItem(text = line, isChecked = false)
                    }
                }
            return parsed.ifEmpty { listOf(ChecklistItem(text = "", isChecked = false)) }
        }

        fun fromJson(json: JSONObject): SecureNote {
            val tagsList = mutableListOf<String>()
            val tagsArray = json.optJSONArray("tags")
            if (tagsArray != null) {
                for (i in 0 until tagsArray.length()) {
                    tagsList.add(tagsArray.getString(i))
                }
            }

            val rawContent = json.optString("content", "")
            val isChecklistFlag = json.optBoolean("isChecklist", false)
            val checklistList = mutableListOf<ChecklistItem>()
            val checklistArray = json.optJSONArray("checklistItems")
            if (checklistArray != null && checklistArray.length() > 0) {
                for (i in 0 until checklistArray.length()) {
                    checklistArray.optJSONObject(i)?.let {
                        checklistList.add(ChecklistItem.fromJson(it))
                    }
                }
            } else if (isChecklistFlag && rawContent.isNotBlank()) {
                checklistList.addAll(linesToChecklist(rawContent))
            }

            val updated = json.optLong("updatedAt", System.currentTimeMillis())
            val isTrashedFlag = json.optBoolean("isTrashed", false)
            val rawTrashedAt = json.optLong("trashedAt", 0L)
            val resolvedTrashedAt = when {
                !isTrashedFlag -> 0L
                rawTrashedAt > 0L -> rawTrashedAt
                else -> updated
            }
            return SecureNote(
                id = json.optString("id", UUID.randomUUID().toString()),
                title = json.optString("title", ""),
                content = rawContent,
                category = json.optString("category", "默认"),
                updatedAt = updated,
                createdAt = json.optLong("createdAt", updated),
                isPinned = json.optBoolean("isPinned", false),
                isFavorite = json.optBoolean("isFavorite", false),
                tags = tagsList.toList(),
                colorKey = json.optString("colorKey", "DEFAULT"),
                isChecklist = isChecklistFlag,
                checklistItems = checklistList.toList(),
                isArchived = json.optBoolean("isArchived", false),
                isTrashed = isTrashedFlag,
                isLocked = json.optBoolean("isLocked", false),
                trashedAt = resolvedTrashedAt,
                attachments = NoteAttachment.parseList(json),
                expiresAt = json.optLong("expiresAt", 0L).coerceAtLeast(0L)
            )
        }
    }
}
