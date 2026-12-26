package net.zerotrust.notes

import android.content.SharedPreferences
import net.zerotrust.notes.sync.NotesMergePlanner
import org.json.JSONObject

/**
 * 记事本删除墓碑（带 TTL 与容量上限裁剪）、操作前墓碑快照及三方合并基线指纹存储。
 */
internal class NotesTombstoneStore(
    private val prefs: SharedPreferences
) {
    private fun readTombstoneTimestampMap(): MutableMap<String, Long> {
        val raw = prefs.getString(KEY_DELETED_TIMESTAMPS, null) ?: return LinkedHashMap()
        return try {
            val obj = JSONObject(raw)
            val map = LinkedHashMap<String, Long>(obj.length())
            val keys = obj.keys()
            while (keys.hasNext()) {
                val id = keys.next()
                val ts = obj.optLong(id, 0L)
                if (ts > 0L) map[id] = ts
            }
            map
        } catch (_: Exception) {
            LinkedHashMap()
        }
    }

    private fun expiryMarkers(): Set<String> = prefs.getStringSet(KEY_EXPIRED_IDS, emptySet()).orEmpty()

    private fun persistTombstones(
        ids: Set<String>, timestamps: Map<String, Long>, commitSync: Boolean = false,
        expired: Set<String> = expiryMarkers()
    ) {
        val tsObj = JSONObject()
        for (id in ids) {
            timestamps[id]?.let { if (it > 0L) tsObj.put(id, it) }
        }
        val editor = prefs.edit()
            .putStringSet(KEY_DELETED_IDS, ids.toSet())
            .putStringSet(KEY_EXPIRED_IDS, expired.intersect(ids))
            .putString(KEY_DELETED_TIMESTAMPS, tsObj.toString())
        if (commitSync) {
            check(editor.commit()) { "删除标记未写入磁盘" }
        } else editor.apply()
    }

    @Synchronized
    fun pruneExpiredDeletedIds(
        nowMs: Long = System.currentTimeMillis(),
        ttlMs: Long = NotesPreferences.DEFAULT_TOMBSTONE_TTL_MS,
        maxEntries: Int = NotesPreferences.MAX_TOMBSTONE_COUNT
    ): Int {
        val rawIds = prefs.getStringSet(KEY_DELETED_IDS, emptySet())?.toSet() ?: emptySet()
        val timestamps = readTombstoneTimestampMap()
        if (rawIds.isEmpty()) {
            if (timestamps.isNotEmpty()) {
                prefs.edit().remove(KEY_DELETED_TIMESTAMPS).apply()
            }
            return 0
        }

        var changed = false
        val cutoff = nowMs - ttlMs
        val validEntries = ArrayList<Pair<String, Long>>(rawIds.size)

        if (timestamps.keys.removeAll { it !in rawIds }) {
            changed = true
        }

        for (id in rawIds) {
            val existingTs = timestamps[id]
            val effectiveTs = if (existingTs != null && existingTs > 0L) {
                existingTs
            } else {
                changed = true
                timestamps[id] = nowMs
                nowMs
            }
            if (effectiveTs >= cutoff) {
                validEntries.add(id to effectiveTs)
            } else {
                changed = true
            }
        }

        val cappedEntries = if (maxEntries > 0 && validEntries.size > maxEntries) {
            changed = true
            validEntries.sortedByDescending { it.second }.take(maxEntries)
        } else {
            validEntries
        }

        val finalIds = cappedEntries.mapTo(LinkedHashSet(cappedEntries.size)) { it.first }
        val finalTimestamps = LinkedHashMap<String, Long>(cappedEntries.size)
        for ((id, ts) in cappedEntries) {
            finalTimestamps[id] = ts
        }

        val prunedCount = (rawIds.size - finalIds.size).coerceAtLeast(0)
        if (changed) {
            persistTombstones(finalIds, finalTimestamps)
        }
        return prunedCount
    }

    @Synchronized
    fun getDeletedNoteIds(nowMs: Long = System.currentTimeMillis()): Set<String> {
        pruneExpiredDeletedIds(nowMs = nowMs)
        return prefs.getStringSet(KEY_DELETED_IDS, emptySet())?.toSet() ?: emptySet()
    }

    @Synchronized
    fun getExpiredNoteIds(): Set<String> = expiryMarkers().intersect(getDeletedNoteIds())

    @Synchronized
    fun recordExpiredNoteIds(ids: Set<String>) {
        if (ids.isEmpty()) return
        val now = System.currentTimeMillis()
        val all = getDeletedNoteIds() + ids
        val times = readTombstoneTimestampMap()
        ids.forEach { times[it] = now }
        persistTombstones(all, times, commitSync = true, expired = expiryMarkers() + ids)
        if (all.size > NotesPreferences.MAX_TOMBSTONE_COUNT) pruneExpiredDeletedIds(now)
    }

    @Synchronized
    fun recordDeletedNoteId(id: String, deletedAtMs: Long = System.currentTimeMillis()) {
        if (id.isBlank()) return
        val currentIds = getDeletedNoteIds(deletedAtMs).toMutableSet()
        val timestamps = readTombstoneTimestampMap()
        currentIds.add(id)
        timestamps[id] = deletedAtMs
        persistTombstones(currentIds, timestamps)
        if (currentIds.size > NotesPreferences.MAX_TOMBSTONE_COUNT) {
            pruneExpiredDeletedIds(nowMs = deletedAtMs)
        }
    }

    @Synchronized
    fun mergeDeletedNoteIds(ids: Collection<String>, recordedAtMs: Long = System.currentTimeMillis()) {
        if (ids.isEmpty()) return
        val currentIds = getDeletedNoteIds(recordedAtMs).toMutableSet()
        val timestamps = readTombstoneTimestampMap()
        for (id in ids) {
            if (id.isNotBlank()) {
                currentIds.add(id)
                timestamps.putIfAbsent(id, recordedAtMs)
            }
        }
        persistTombstones(currentIds, timestamps)
        if (currentIds.size > NotesPreferences.MAX_TOMBSTONE_COUNT) {
            pruneExpiredDeletedIds(nowMs = recordedAtMs)
        }
    }

    @Synchronized
    fun removeDeletedNoteIds(ids: Collection<String>) {
        if (ids.isEmpty()) return
        val toRemove = ids.toSet() - expiryMarkers()
        val currentIds = (prefs.getStringSet(KEY_DELETED_IDS, emptySet()) ?: emptySet()).toMutableSet()
        val timestamps = readTombstoneTimestampMap()
        val removedFromSet = currentIds.removeAll(toRemove)
        val removedFromTs = timestamps.keys.removeAll(toRemove)
        if (removedFromSet || removedFromTs) {
            persistTombstones(currentIds, timestamps)
        }
    }

    @Synchronized
    fun savePreSyncDeletedIdsSnapshot(ids: Set<String>) {
        prefs.edit()
            .putStringSet(KEY_PRE_SYNC_DELETED_IDS, ids.toSet())
            .putBoolean(KEY_HAS_PRE_SYNC_DELETED, true)
            .commit()
    }

    @Synchronized
    fun restorePreSyncDeletedIdsSnapshot(): Boolean {
        if (!prefs.getBoolean(KEY_HAS_PRE_SYNC_DELETED, false)) return false
        val saved = prefs.getStringSet(KEY_PRE_SYNC_DELETED_IDS, emptySet()).orEmpty() + getExpiredNoteIds()
        val now = System.currentTimeMillis()
        val timestamps = readTombstoneTimestampMap()
        timestamps.keys.retainAll(saved)
        for (id in saved) {
            timestamps.putIfAbsent(id, now)
        }
        persistTombstones(saved, timestamps, commitSync = true)
        return true
    }

    fun getSyncBaselineHashes(): Map<String, String> {
        val raw = prefs.getString(KEY_SYNC_BASELINE_HASHES, null) ?: return emptyMap()
        return try {
            val obj = JSONObject(raw)
            val map = LinkedHashMap<String, String>(obj.length())
            val keys = obj.keys()
            while (keys.hasNext()) {
                val id = keys.next()
                val hash = obj.optString(id)
                if (hash.isNotBlank()) map[id] = hash
            }
            map
        } catch (_: Exception) {
            emptyMap()
        }
    }

    fun saveSyncBaselineHashes(notes: List<SecureNote>) {
        val obj = JSONObject()
        for (note in notes) {
            if (!note.isEffectivelyBlank()) {
                obj.put(note.id, NotesMergePlanner.computeContentHash(note))
            }
        }
        prefs.edit().putString(KEY_SYNC_BASELINE_HASHES, obj.toString()).apply()
    }

    companion object {
        private const val KEY_EXPIRED_IDS = "expired_note_ids"
        private const val KEY_DELETED_IDS = "deleted_ids"
        private const val KEY_DELETED_TIMESTAMPS = "deleted_ids_timestamps_json"
        private const val KEY_PRE_SYNC_DELETED_IDS = "pre_sync_deleted_ids_snapshot"
        private const val KEY_HAS_PRE_SYNC_DELETED = "has_pre_sync_deleted_snapshot"
        private const val KEY_SYNC_BASELINE_HASHES = "sync_baseline_content_hashes_json"
    }
}
