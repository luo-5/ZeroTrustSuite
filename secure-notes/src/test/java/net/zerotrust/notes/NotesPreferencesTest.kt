package net.zerotrust.notes

import android.content.SharedPreferences
import net.zerotrust.crypto.PinHasher
import org.junit.Assert.*
import org.junit.Test
import java.security.MessageDigest

class NotesPreferencesTest {

    private class InMemorySharedPreferences : SharedPreferences {
        private val store = LinkedHashMap<String, Any?>()

        private fun copyValue(v: Any?): Any? {
            return if (v is Set<*>) HashSet(v.filterIsInstance<String>()) else v
        }

        override fun getAll(): MutableMap<String, *> {
            return store.mapValues { copyValue(it.value) }.toMutableMap()
        }

        override fun getString(key: String?, defValue: String?): String? =
            (store[key] as? String) ?: defValue

        @Suppress("UNCHECKED_CAST")
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? {
            val raw = store[key] as? Set<String> ?: return defValues
            return HashSet(raw)
        }

        override fun getInt(key: String?, defValue: Int): Int = (store[key] as? Int) ?: defValue
        override fun getLong(key: String?, defValue: Long): Long = (store[key] as? Long) ?: defValue
        override fun getFloat(key: String?, defValue: Float): Float = (store[key] as? Float) ?: defValue
        override fun getBoolean(key: String?, defValue: Boolean): Boolean = (store[key] as? Boolean) ?: defValue
        override fun contains(key: String?): Boolean = store.containsKey(key)

        override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor {
            private val pending = LinkedHashMap<String, Any?>()
            private var clearAll = false

            override fun putString(key: String?, value: String?): SharedPreferences.Editor = apply {
                if (key != null) pending[key] = value
            }

            override fun putStringSet(key: String?, values: MutableSet<String>?): SharedPreferences.Editor = apply {
                if (key != null) pending[key] = values?.let { HashSet(it) }
            }

            override fun putInt(key: String?, value: Int): SharedPreferences.Editor = apply {
                if (key != null) pending[key] = value
            }

            override fun putLong(key: String?, value: Long): SharedPreferences.Editor = apply {
                if (key != null) pending[key] = value
            }

            override fun putFloat(key: String?, value: Float): SharedPreferences.Editor = apply {
                if (key != null) pending[key] = value
            }

            override fun putBoolean(key: String?, value: Boolean): SharedPreferences.Editor = apply {
                if (key != null) pending[key] = value
            }

            override fun remove(key: String?): SharedPreferences.Editor = apply {
                if (key != null) pending[key] = null
            }

            override fun clear(): SharedPreferences.Editor = apply {
                clearAll = true
                pending.clear()
            }

            override fun commit(): Boolean {
                if (clearAll) store.clear()
                for ((k, v) in pending) {
                    if (v == null) store.remove(k) else store[k] = copyValue(v)
                }
                return true
            }

            override fun apply() {
                commit()
            }
        }

        override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
        override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
    }

    @Test
    fun testPrivacyPinValidationAndLegacyV1RehashToArgon2id() {
        val rawPrefs = InMemorySharedPreferences()
        val notesPrefs = NotesPreferences(rawPrefs)

        assertFalse(notesPrefs.hasCustomPrivacyPin())
        assertFalse(notesPrefs.verifyPrivacyPin("2580".toCharArray()))

        // 短于 MIN_PIN_LENGTH 必须拒绝
        assertFalse(notesPrefs.setPrivacyPin("123".toCharArray()))
        assertFalse(notesPrefs.hasCustomPrivacyPin())

        // 合法 PIN 写入即采用 V2 Argon2id 哈希
        assertTrue(notesPrefs.setPrivacyPin("482910".toCharArray()))
        assertTrue(notesPrefs.hasCustomPrivacyPin())
        val storedHash = rawPrefs.getString("keep_privacy_pin_hash", "")!!
        assertTrue(PinHasher.isModernHash(storedHash))
        assertTrue(notesPrefs.verifyPrivacyPin("482910".toCharArray()))
        assertFalse(notesPrefs.verifyPrivacyPin("000000".toCharArray()))

        // 模拟旧版 V1 SHA-256 哈希，首次验证通过后应自动无感迁移至 V2 Argon2id
        val legacyPin = "9527"
        val legacyDigest = MessageDigest.getInstance("SHA-256")
            .digest(("ZT_PIN_SALT_V1:$legacyPin").toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
        rawPrefs.edit().putString("keep_privacy_pin_hash", legacyDigest).commit()

        assertFalse(PinHasher.isModernHash(rawPrefs.getString("keep_privacy_pin_hash", "")!!))
        assertTrue(notesPrefs.verifyPrivacyPin(legacyPin.toCharArray()))
        assertTrue(PinHasher.isModernHash(rawPrefs.getString("keep_privacy_pin_hash", "")!!))
        assertTrue(notesPrefs.verifyPrivacyPin(legacyPin.toCharArray()))
    }

    @Test
    fun testTombstoneTtlPruningLegacyBackfillAndMaxCapEviction() {
        val rawPrefs = InMemorySharedPreferences()
        val notesPrefs = NotesPreferences(rawPrefs)
        val t0 = 1_700_000_000_000L

        // 1. 写入两条带不同时间戳的墓碑 + 模拟两条无时间戳的旧版墓碑
        notesPrefs.recordDeletedNoteId("fresh-1", deletedAtMs = t0 - 10_000L)
        notesPrefs.recordDeletedNoteId("expired-1", deletedAtMs = t0 - NotesPreferences.DEFAULT_TOMBSTONE_TTL_MS - 5_000L)
        val rawSet = rawPrefs.getStringSet("deleted_ids", mutableSetOf())!!.toMutableSet()
        rawSet.add("legacy-no-ts")
        rawPrefs.edit().putStringSet("deleted_ids", rawSet).commit()

        // 自动回填旧条目并淘汰超过 TTL 的 expired-1
        val loaded = notesPrefs.getDeletedNoteIds(nowMs = t0)
        assertTrue("fresh-1" in loaded)
        assertTrue("legacy-no-ts" in loaded)
        assertFalse("expired-1" in loaded)

        // 2. 验证超过 maxEntries 时优先淘汰最旧时间戳条目
        val prunedCount = notesPrefs.pruneExpiredDeletedIds(nowMs = t0, ttlMs = NotesPreferences.DEFAULT_TOMBSTONE_TTL_MS, maxEntries = 10)
        assertEquals(0, prunedCount)

        for (i in 1..15) {
            notesPrefs.recordDeletedNoteId("cap-$i", deletedAtMs = t0 + i * 1000L)
        }
        val evicted = notesPrefs.pruneExpiredDeletedIds(nowMs = t0 + 20_000L, maxEntries = 5)
        assertTrue(evicted > 0)
        val remaining = notesPrefs.getDeletedNoteIds(nowMs = t0 + 20_000L)
        assertEquals(5, remaining.size)
        for (i in 11..15) {
            assertTrue("cap-$i" in remaining)
        }
        assertFalse("cap-1" in remaining)
    }

    @Test
    fun testPreSyncDeletedIdsSnapshotAndBaselineHashRoundtrip() {
        val rawPrefs = InMemorySharedPreferences()
        val notesPrefs = NotesPreferences(rawPrefs)
        val t0 = 1_750_000_000_000L

        notesPrefs.savePreSyncDeletedIdsSnapshot(setOf("keep-a", "keep-b"))
        notesPrefs.recordDeletedNoteId("bad-sync-del", deletedAtMs = t0)
        notesPrefs.removeDeletedNoteIds(listOf("keep-a"))

        assertTrue(notesPrefs.restorePreSyncDeletedIdsSnapshot())
        val restoredIds = notesPrefs.getDeletedNoteIds(nowMs = t0 + 1000L)
        assertEquals(setOf("keep-a", "keep-b"), restoredIds)

        val note = SecureNote(id = "n-1", title = "Baseline", content = "V1", tags = listOf("T1"))
        notesPrefs.saveSyncBaselineHashes(listOf(note))
        val baselines = notesPrefs.getSyncBaselineHashes()
        assertEquals(1, baselines.size)
        assertNotNull(baselines["n-1"])
    }
}
