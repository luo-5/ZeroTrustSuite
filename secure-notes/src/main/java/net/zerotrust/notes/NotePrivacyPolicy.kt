package net.zerotrust.notes

import java.text.Collator
import java.util.Locale

enum class KeepDrawerSection(val title: String) {
    NOTES("记事"),
    LOCKED("私密保险箱"),
    ARCHIVE("归档"),
    TRASH("回收站"),
    LABEL("标签")
}

enum class NoteSortOrder(val label: String, val shortLabel: String) {
    UPDATED_DESC("按修改时间排序", "修改时间"),
    CREATED_DESC("按创建时间排序", "创建时间"),
    TITLE_ASC("按标题字母排序", "标题A-Z")
}

/**
 * 锁定便签侧信道防护与隐私显示策略（纯 Kotlin，可直接在 JVM 单测验证）
 *
 * 1. BiometricPrompt 标题恒为通用文本 `"解锁私密记事"`，严禁暴露真实标题。
 * 2. 抽屉标签列表自动剔除仅归属于未解锁私密便签的私有标签，防止旁路泄露标签名。
 * 3. 搜索与标签筛选禁止命中未解锁私密便签的标题、正文或标签。
 * 4. 标题排序 (`TITLE_ASC`) 将未解锁私密便签隔离至同置顶分组末尾并按时间倒序排列，
 *    禁止将其密文/真实标题混入可见便签字典序，防止通过相邻顺序推断字母序。
 */
object NotePrivacyPolicy {
    const val UNLOCK_PRIVATE_NOTE_PROMPT_TITLE = "解锁私密记事"
    const val MASKED_LOCKED_NOTE_TITLE = "私密记事"

    fun isNoteLockedHidden(note: SecureNote, sessionUnlockedIds: Set<String>): Boolean =
        note.isLocked && note.id !in sessionUnlockedIds

    fun displayTitleForListOrPreview(
        note: SecureNote,
        sessionUnlockedIds: Set<String>,
        untitledFallback: String = "无标题记事"
    ): String {
        return if (isNoteLockedHidden(note, sessionUnlockedIds)) {
            MASKED_LOCKED_NOTE_TITLE
        } else {
            note.title.ifBlank { untitledFallback }
        }
    }

    fun visibleDrawerLabels(
        notes: List<SecureNote>,
        customLabels: List<String>,
        sessionUnlockedIds: Set<String>
    ): List<String> {
        val visibleTags = LinkedHashSet<String>()
        val lockedOnlyCandidates = LinkedHashSet<String>()

        for (note in notes) {
            if (note.isEffectivelyBlank()) continue
            if (isNoteLockedHidden(note, sessionUnlockedIds)) {
                lockedOnlyCandidates.addAll(note.tags)
            } else if (!note.isTrashed) {
                visibleTags.addAll(note.tags)
            }
        }

        val privateOnlyTags = lockedOnlyCandidates - visibleTags
        return (customLabels + visibleTags)
            .distinct()
            .filter { it !in privateOnlyTags }
    }

    fun matchesFilter(
        note: SecureNote,
        section: KeepDrawerSection,
        selectedLabel: String?,
        selectedColor: String?,
        searchQuery: String,
        sessionUnlockedIds: Set<String>
    ): Boolean {
        if (note.isEffectivelyBlank()) return false
        val lockedHidden = isNoteLockedHidden(note, sessionUnlockedIds)

        val sectionMatch = when (section) {
            KeepDrawerSection.NOTES -> !note.isArchived && !note.isTrashed
            KeepDrawerSection.LOCKED -> note.isLocked && !note.isTrashed
            KeepDrawerSection.ARCHIVE -> note.isArchived && !note.isTrashed
            KeepDrawerSection.TRASH -> note.isTrashed
            KeepDrawerSection.LABEL -> {
                if (note.isTrashed) {
                    false
                } else if (selectedLabel == null) {
                    true
                } else {
                    !lockedHidden && selectedLabel in note.tags
                }
            }
        }
        if (!sectionMatch) return false

        if (selectedColor != null && !note.colorKey.equals(selectedColor, ignoreCase = true)) {
            return false
        }

        if (searchQuery.isBlank()) return true
        val query = searchQuery.trim()
        return if (lockedHidden) {
            MASKED_LOCKED_NOTE_TITLE.contains(query, ignoreCase = true)
        } else {
            note.title.contains(query, ignoreCase = true) ||
                note.resolvedPlainText().contains(query, ignoreCase = true) ||
                note.tags.any { it.contains(query, ignoreCase = true) }
        }
    }

    fun sortNotes(
        notes: List<SecureNote>,
        sortOrder: NoteSortOrder,
        sessionUnlockedIds: Set<String>,
        locale: Locale = Locale.getDefault()
    ): List<SecureNote> {
        return when (sortOrder) {
            NoteSortOrder.UPDATED_DESC -> notes.sortedWith(
                compareByDescending<SecureNote> { it.isPinned }
                    .thenByDescending { it.updatedAt }
                    .thenBy { it.id }
            )
            NoteSortOrder.CREATED_DESC -> notes.sortedWith(
                compareByDescending<SecureNote> { it.isPinned }
                    .thenByDescending { it.createdAt }
                    .thenBy { it.id }
            )
            NoteSortOrder.TITLE_ASC -> {
                val collator = Collator.getInstance(locale).apply {
                    strength = Collator.PRIMARY
                }
                notes.sortedWith { a, b ->
                    val pinCmp = b.isPinned.compareTo(a.isPinned)
                    if (pinCmp != 0) return@sortedWith pinCmp

                    val aHidden = isNoteLockedHidden(a, sessionUnlockedIds)
                    val bHidden = isNoteLockedHidden(b, sessionUnlockedIds)
                    val privacyCmp = aHidden.compareTo(bHidden)
                    if (privacyCmp != 0) return@sortedWith privacyCmp

                    if (aHidden && bHidden) {
                        val timeCmp = b.updatedAt.compareTo(a.updatedAt)
                        if (timeCmp != 0) timeCmp else a.id.compareTo(b.id)
                    } else {
                        val titleCmp = collator.compare(a.title.trim(), b.title.trim())
                        if (titleCmp != 0) titleCmp else b.updatedAt.compareTo(a.updatedAt)
                    }
                }
            }
        }
    }
}
