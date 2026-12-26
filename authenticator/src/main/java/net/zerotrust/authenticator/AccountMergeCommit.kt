package net.zerotrust.authenticator

import net.zerotrust.authenticator.AccountVaultHelpers.withCounterFloor
import net.zerotrust.authenticator.sync.PullMergePlanner

/** Caller owns ioMutex. Publish deletion metadata only after the atomic vault write. */
internal fun AccountVaultDiskStore.commitMerge(
    securityPrefs: AuthSecurityPreferences,
    toAdd: List<TotpAccount>,
    toUpdate: List<TotpAccount>,
    toRestore: List<TotpAccount>,
    expectedLocal: List<TotpAccount>?,
    remoteTombstones: Set<String>,
    confirmedDeletedIds: Set<String>,
    twoWaySync: Boolean,
    remoteOrder: List<TotpAccount>
): AccountStorage.ResolvedMergeResult {
    check(!isVaultLocked)
    val list = loadOrCachedMutable()
    check(expectedLocal == null || expectedLocal == list) { "本地账号已变化，请重新同步" }
    savePreOpSnapshotLocked().getOrThrow()
    check(!isVaultLocked)
    val restoredIds = toRestore.mapTo(mutableSetOf()) { it.id }
    val removed = list.filter { it.id in confirmedDeletedIds && it.id !in restoredIds }
    list.removeAll(removed.toSet())
    val revived = (toRestore + toAdd + toUpdate).toMutableList()
    var added = 0
    var updated = 0
    var restored = 0

    fun upsert(source: TotpAccount, isRestore: Boolean) {
        val now = System.currentTimeMillis()
        val acc = if (isRestore) AccountPolicy.move(source, false, now) else source
        val idKey = PullMergePlanner.AccountIdentityKey.fromAccount(acc)
        val fp = acc.normalizedFingerprint()
        val idx = list.indexOfFirst {
            it.id == acc.id || it.normalizedFingerprint() == fp || PullMergePlanner.AccountIdentityKey.fromAccount(it) == idKey
        }
        if (idx >= 0) {
            val existing = list[idx]
            revived.add(existing)
            val stamp = if (PullMergePlanner.isSameValue(existing, acc)) acc.updatedAt else now
            val pinned = if (twoWaySync) acc.isPinned else acc.isPinned || existing.isPinned
            list[idx] = acc.withCounterFloor(existing).copy(
                id = existing.id, isPinned = pinned, updatedAt = stamp
            )
            updated++
        } else {
            list.add(0, acc)
            if (isRestore) restored++ else added++
        }
    }

    toRestore.forEach { upsert(it, isRestore = true) }
    toAdd.forEach { upsert(it, isRestore = false) }
    toUpdate.forEach { upsert(it, isRestore = false) }

    if (twoWaySync && remoteOrder.isNotEmpty()) {
        val rank = remoteOrder.mapIndexed { i, row -> row.id to i }.toMap()
        val stamps = remoteOrder.associate { it.id to it.updatedAt }
        list.sortBy { rank[it.id] ?: Int.MAX_VALUE }
        list.replaceAll { it.copy(updatedAt = maxOf(it.updatedAt, stamps[it.id] ?: 0L)) }
    }
    TotpGenerator.clearCache()
    val saved = commitListLocked(list, local = !twoWaySync)
    check(!isVaultLocked && lastDiskWriteError == null && lastCorruptError == null) { "合并未写入金库" }
    securityPrefs.mergeDeletedTombstones(remoteTombstones)
    removed.forEach(securityPrefs::recordDeletedAccount)
    if (securityPrefs.getDeletedTombstones().isNotEmpty()) {
        val live = saved.mapTo(hashSetOf()) { it.normalizedFingerprint() }
        revived.filter { it.normalizedFingerprint() in live }.forEach(securityPrefs::clearDeletedTombstone)
    }
    return AccountStorage.ResolvedMergeResult(addedCount = added, updatedCount = updated, restoredCount = restored)
}
