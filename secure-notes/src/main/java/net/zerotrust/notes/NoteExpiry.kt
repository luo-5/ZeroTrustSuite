package net.zerotrust.notes

private const val HOUR = 3_600_000L

enum class NoteExpiryPreset(val label: String, private val duration: Long) {
    NEVER("永不", 0),
    ONE_HOUR("1 小时", HOUR),
    ONE_DAY("24 小时", 24 * HOUR),
    ONE_WEEK("7 天", 7 * 24 * HOUR),
    THIRTY_DAYS("30 天", 30 * 24 * HOUR);

    fun deadline(nowMs: Long): Long =
        if (duration == 0L) 0 else nowMs.coerceIn(0, Long.MAX_VALUE - duration) + duration
}

fun SecureNote.isExpired(nowMs: Long = System.currentTimeMillis()): Boolean = expiresAt in 1..nowMs

/** A deadline inferred from a row in an old backup has no deletion record yet. */
data class ElapsedTimer(val updatedAt: Long, val deadline: Long) {
    fun supersededBy(note: SecureNote): Boolean =
        note.updatedAt > updatedAt && note.updatedAt < deadline && note.expiresAt != deadline
}

internal object NoteExpiry {
    fun superseded(timers: Map<String, ElapsedTimer>, live: List<SecureNote>): Set<String> {
        if (timers.isEmpty()) return emptySet()
        return live.asSequence().filter { timers[it.id]?.supersededBy(it) == true }.map { it.id }.toSet()
    }

    /** Never keep a second row with the same ID as an expired note. */
    fun dueIds(notes: List<SecureNote>, nowMs: Long): Set<String> =
        notes.asSequence().filter { it.isExpired(nowMs) }.map { it.id }.toCollection(linkedSetOf())

    fun earliest(notes: List<SecureNote>): Long =
        notes.asSequence().map { it.expiresAt }.filter { it > 0 }.minOrNull() ?: 0L

    fun label(expiresAt: Long, nowMs: Long, hidden: Boolean = false): String? {
        if (hidden || expiresAt <= 0) return null
        if (expiresAt <= nowMs) return "已到期"
        val remaining = expiresAt - nowMs.coerceAtLeast(0)
        fun rounded(unit: Long) = 1 + (remaining - 1) / unit
        return when {
            remaining > 24 * HOUR -> "${rounded(24 * HOUR)} 天后销毁"
            remaining >= HOUR -> "${rounded(HOUR)} 小时后销毁"
            remaining >= 60_000L -> "${rounded(60_000L)} 分钟后销毁"
            else -> "即将销毁"
        }
    }
}
