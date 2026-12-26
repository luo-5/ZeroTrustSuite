package net.zerotrust.notes

/** Caller owns ioMutex. Keep read-time cleanup outside the corruption handler for decryption. */
internal fun NotesVaultDiskStore.currentLocked(): List<SecureNote> {
    if (isVaultLocked) return emptyList()
    val cached = synchronized(cacheLock) { cachedNotes }
    val rows = cached ?: loadFromDiskInternal()
    if (isVaultLocked || lastCorruptError != null) return emptyList()
    val now = clock()
    if (cached != null && !needsMigration && pendingExpiry.isEmpty() &&
        rows.none { it.isExpired(now) || it.isTrashed }) return rows
    return commitCleanLocked(rows, preferences.getDeletedNoteIds(), reading = true, now = now)
}

internal fun NotesVaultDiskStore.commitCleanLocked(
    rows: List<SecureNote>,
    deleted: Set<String>,
    incomingExpired: Set<String> = emptySet(),
    twoWaySync: Boolean = false,
    reading: Boolean = false,
    now: Long = clock()
): List<SecureNote> {
    if (isVaultLocked) return emptyList()
    val known = preferences.getExpiredNoteIds()
    val previous = synchronized(cacheLock) { cachedNotes }.orEmpty()
    // A stale draft, late callback or timer cancellation after the deadline cannot revive an ID.
    val due = NoteExpiry.dueIds(rows, now) + if (reading) emptySet() else NoteExpiry.dueIds(previous, now)
    val expired = known + incomingExpired + due + pendingExpiry
    val newExpired = (expired - known) + pendingExpiry
    val obsolete = rows.filter { it.id in expired || LegacyDemoCleaner.isBuiltInDemoNote(it) }
    val removeIds = obsolete.mapTo(mutableSetOf()) { it.id }
    val trash = NotesVaultRepository.purgeExpiredTrashedNotes(rows.filterNot { it.id in removeIds }, now)
    removeIds.addAll(trash.purgedIds)
    if (reading && removeIds.isEmpty() && !needsMigration && newExpired.isEmpty()) return rows
    val kept = trash.keptNotes.toList()
    if (!persistVaultInternal(kept, deleted = deleted + removeIds + expired, expired = expired)) {
        // A failed rewrite is never a successful deletion. Hide stale rows and retry from disk.
        if (reading && removeIds.isNotEmpty()) synchronized(cacheLock) { cachedNotes = null }
        return if (reading) kept else previous.filterNot { it.id in expired }
    }
    needsMigration = false
    synchronized(cacheLock) {
        if (!isVaultLocked) {
            cachedNotes = kept
            lastCorruptError = null
            publishVaultError()
        }
    }
    preferences.mergeDeletedNoteIds(removeIds - expired)
    recordExpiryLocked(newExpired)
    if ((!reading && !twoWaySync) || removeIds.isNotEmpty() || due.isNotEmpty()) onMutation()
    return if (isVaultLocked) emptyList() else kept
}

internal fun NotesVaultDiskStore.recordExpiryLocked(ids: Set<String>) {
    if (ids.isEmpty()) return
    pendingExpiry = ids
    try {
        preferences.recordExpiredNoteIds(ids)
        scrubExpiredSnapshotLocked(ids)
        pendingExpiry = emptySet()
    } catch (_: Exception) {
        lastDiskWriteError = "已移除到期记事，删除标记或快照尚未写入，请检查本机存储后重试"
        publishVaultError()
    } finally {
        onExpired(ids)
    }
}
