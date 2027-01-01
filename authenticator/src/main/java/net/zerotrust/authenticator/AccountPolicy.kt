package net.zerotrust.authenticator

import java.util.Locale

object AccountPolicy {
    const val DAY_MS = 86_400_000L
    const val RETENTION_MS = 30 * DAY_MS

    fun expired(account: TotpAccount, nowMs: Long): Boolean = account.isTrashed && account.trashedAt > 0 &&
        nowMs >= account.trashedAt && nowMs - account.trashedAt >= RETENTION_MS

    fun move(account: TotpAccount, trash: Boolean, nowMs: Long): TotpAccount =
        if (account.isTrashed == trash) account else account.copy(
            isTrashed = trash,
            trashedAt = if (trash) nowMs else 0,
            updatedAt = maxOf(nowMs, account.updatedAt.coerceAtMost(Long.MAX_VALUE - 1) + 1)
        )

    fun normalizeTags(values: List<String>): List<String> = values.map(String::trim).filter(String::isNotEmpty)
        .distinctBy { it.lowercase(Locale.ROOT) }

    fun parseTags(text: String): List<String> = normalizeTags(text.split(',', '，', '\n'))

    fun tags(accounts: List<TotpAccount>): List<String> =
        normalizeTags(accounts.filterNot { it.isTrashed }.flatMap { it.tags }).sortedWith(String.CASE_INSENSITIVE_ORDER)

    fun filter(accounts: List<TotpAccount>, query: String, tag: String?): List<TotpAccount> {
        val term = query.trim()
        return accounts.filter { row ->
            !row.isTrashed && (tag == null || row.tags.any { it.equals(tag, ignoreCase = true) }) &&
                (term.isEmpty() || row.issuer.contains(term, ignoreCase = true) ||
                    row.name.contains(term, ignoreCase = true) || row.tags.any { it.contains(term, ignoreCase = true) })
        }
    }

    /** Keep a recoverable deletion on a tie. An explicit newer restore wins. */
    fun mergeMetadata(a: TotpAccount, b: TotpAccount): TotpAccount {
        if (a.updatedAt != b.updatedAt) return if (a.updatedAt > b.updatedAt) a else b
        val winner = when {
            a.isTrashed != b.isTrashed -> if (a.isTrashed) a else b
            a.trashedAt != b.trashedAt -> if (a.trashedAt > b.trashedAt) a else b
            a.id == b.id && a.issuer != b.issuer -> if (a.issuer < b.issuer) a else b
            a.id == b.id && a.name != b.name -> if (a.name < b.name) a else b
            else -> a
        }
        val tags = if (a.tags == b.tags) a.tags else normalizeTags((a.tags + b.tags).sorted())
        return winner.copy(tags = tags, isPinned = a.isPinned || b.isPinned)
    }

    fun sameMetadata(a: TotpAccount, b: TotpAccount): Boolean =
        a.tags == b.tags && a.isPinned == b.isPinned && a.isTrashed == b.isTrashed && a.trashedAt == b.trashedAt

    fun homeCountLabel(activeCount: Int, visibleCount: Int, isFiltered: Boolean): String =
        if (isFiltered) "显示 $visibleCount / 共 $activeCount 个令牌" else "共 $activeCount 个令牌"
}
