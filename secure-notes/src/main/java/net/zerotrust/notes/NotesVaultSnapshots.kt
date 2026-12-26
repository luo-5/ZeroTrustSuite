package net.zerotrust.notes

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import net.zerotrust.crypto.SecureBytes
import java.io.FileNotFoundException

private fun NotesVaultDiskStore.readSnapshotLocked(): SyncManager.UnpackedVaultData {
    val bytes = preOpSnapshotStore?.restoreSnapshot()?.getOrThrow()
        ?: cipherBackend.readVaultMigrating(preOpSnapshotFile, NotesVaultRepository.PRE_OP_SNAPSHOT_AAD).first
    return SecureBytes.use(bytes) { SyncManager.parseInnerVaultPayload(it, clock()) }
}

private fun NotesVaultDiskStore.writeSnapshotLocked(
    notes: List<SecureNote>, deleted: Set<String>, expired: Set<String>
) {
    val bytes = NotesVaultEncoding.encode(notes, deleted, forUndo = true, expiredIds = expired, nowMs = clock())
    SecureBytes.use(bytes) {
        if (preOpSnapshotStore != null) preOpSnapshotStore.saveSnapshot(it).getOrThrow()
        else cipherBackend.writeVaultV2(preOpSnapshotFile, it, NotesVaultRepository.PRE_OP_SNAPSHOT_AAD)
    }
}

/** Keep unrelated rows available for undo, including when the snapshot predates the timer. */
internal fun NotesVaultDiskStore.scrubExpiredSnapshotLocked(ids: Set<String>) {
    if (!hasPreOpSnapshot()) return
    val snapshot = readSnapshotLocked()
    val expired = snapshot.expiredIds + ids
    writeSnapshotLocked(snapshot.notes.filterNot { it.id in expired }, snapshot.deletedIds + expired, expired)
}

internal fun NotesVaultDiskStore.savePreOpSnapshotLocked(): Result<Unit> = runCatching {
    check(!isVaultLocked) { "金库已锁定" }
    val current = currentLocked()
    check(!isVaultLocked && lastCorruptError == null && pendingExpiry.isEmpty()) { "金库状态不可用" }
    writeSnapshotLocked(current, preferences.getDeletedNoteIds(), preferences.getExpiredNoteIds())
}

internal suspend fun NotesVaultDiskStore.restorePreOpSnapshot(): Result<Int> = withContext(Dispatchers.IO) {
    ioMutex.withLock {
        if (isVaultLocked) return@withLock Result.failure(SecurityException("金库已锁定"))
        if (!hasPreOpSnapshot()) {
            return@withLock Result.failure(FileNotFoundException("未找到可用的操作前加密快照"))
        }
        runCatching {
            currentLocked()
            check(!isVaultLocked && pendingExpiry.isEmpty()) { "金库状态不可用" }
            val snapshot = readSnapshotLocked()
            val known = preferences.getExpiredNoteIds()
            val expired = known + snapshot.expiredIds
            val deleted = snapshot.deletedIds + expired
            val kept = snapshot.notes.filterNot { it.id in expired }
            check(persistVaultInternal(kept, recovering = true, deleted = deleted, expired = expired)) {
                "快照还原未写入磁盘"
            }
            preferences.savePreSyncDeletedIdsSnapshot(deleted)
            preferences.restorePreSyncDeletedIdsSnapshot()
            recordExpiryLocked(expired - known)
            synchronized(cacheLock) {
                if (isVaultLocked) throw SecurityException("金库已锁定")
                cachedNotes = kept
                lastCorruptError = null
                publishVaultError()
            }
            kept.size
        }
    }
}
