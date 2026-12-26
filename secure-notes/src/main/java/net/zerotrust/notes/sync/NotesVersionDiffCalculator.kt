package net.zerotrust.notes.sync

import net.zerotrust.notes.NotePrivacyPolicy
import net.zerotrust.notes.SecureNote
import net.zerotrust.notes.isExpired

/** Local -> selected snapshot. No note or attachment objects survive in the preview. */
object NotesVersionDiffCalculator {
    const val HIDDEN = "私密便签已锁定，内容已隐藏"

    data class Entry(val title: String, val lines: List<String>)
    data class Summary(val added: List<Entry>, val removed: List<Entry>, val modified: List<Entry>) {
        val isEmpty: Boolean get() = added.isEmpty() && removed.isEmpty() && modified.isEmpty()
    }

    fun calculate(
        local: List<SecureNote>,
        snapshot: List<SecureNote>,
        sessionUnlockedIds: Set<String> = emptySet()
    ): Summary {
        val now = System.currentTimeMillis()
        val before = local.filterNot { it.isExpired(now) }.associateBy { it.id }
        val after = snapshot.filterNot { it.isExpired(now) }.associateBy { it.id }
        val added = mutableListOf<Entry>()
        val removed = mutableListOf<Entry>()
        val modified = mutableListOf<Entry>()
        for ((id, remote) in after) {
            val current = before[id]
            if (current == null) added.add(entry(null, remote, sessionUnlockedIds))
            else if (!NotesMergePlanner.isContentEquivalent(current, remote)) {
                modified.add(entry(current, remote, sessionUnlockedIds))
            }
        }
        for ((id, current) in before) {
            if (id !in after) removed.add(entry(current, null, sessionUnlockedIds))
        }
        return Summary(added, removed, modified)
    }

    private fun entry(old: SecureNote?, new: SecureNote?, unlocked: Set<String>): Entry {
        if (listOfNotNull(old, new).any { NotePrivacyPolicy.isNoteLockedHidden(it, unlocked) }) {
            return Entry(HIDDEN, emptyList())
        }
        val note = new ?: checkNotNull(old)
        val title = clip(note.title.ifBlank { "无标题记事" })
        val lines = buildList {
            if (old != null && new != null && old.title != new.title) add("原题名 ${clip(old.title)}")
            val before = old?.resolvedPlainText().orEmpty()
            val after = new?.resolvedPlainText().orEmpty()
            if (before != after) addAll(lineChanges(before, after))
            if (old?.attachments.orEmpty().map { it.sha256 } != new?.attachments.orEmpty().map { it.sha256 }) {
                add("图片变更  ${old?.attachments?.size ?: 0} → ${new?.attachments?.size ?: 0} 张")
            }
            if (old != null && new != null) {
                if (old.expiresAt != new.expiresAt) add("定时销毁设置已变更")
                if (old.isTrashed != new.isTrashed) add(if (new.isTrashed) "移入回收站" else "移出回收站")
                if (old.isLocked != new.isLocked) add(if (new.isLocked) "开启私密锁" else "解除私密锁")
                if (isEmpty()) add("标签、格式或其他属性变更")
            }
        }
        return Entry(title, lines)
    }

    // Preview the first changes with one line of look-ahead. Bound both output and working
    // memory for long notes instead of allocating a quadratic edit-distance matrix.
    private fun lineChanges(before: String, after: String): List<String> = buildList {
        val old = before.lineSequence().takeIf { before.isNotEmpty() }?.iterator()
        val new = after.lineSequence().takeIf { after.isNotEmpty() }?.iterator()
        fun Iterator<String>?.read(): String? = if (this != null && hasNext()) next() else null
        var left = old.read()
        var right = new.read()
        var leftLine = 1
        var rightLine = 1
        while ((left != null || right != null) && size < 4) {
            if (left == right) {
                left = old.read()
                right = new.read()
                leftLine++
                rightLine++
                continue
            }
            val nextLeft = old.read()
            val nextRight = new.read()
            if (left != null && nextRight != left) add("− ${leftLine}  ${clip(left)}")
            if (right != null && nextLeft != right && size < 4) add("+ ${rightLine}  ${clip(right)}")
            if (left != null && nextRight == left) {
                left = nextLeft
                right = new.read()
                leftLine++
                rightLine += 2
            } else if (right != null && nextLeft == right) {
                left = old.read()
                right = nextRight
                leftLine += 2
                rightLine++
            } else {
                left = nextLeft
                right = nextRight
                leftLine++
                rightLine++
            }
        }
    }

    private fun clip(value: String): String =
        if (value.length <= 96) value else value.take(95).trimEnd { it.isHighSurrogate() } + "…"
}
