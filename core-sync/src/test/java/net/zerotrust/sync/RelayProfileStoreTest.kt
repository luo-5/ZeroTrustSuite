package net.zerotrust.sync

import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RelayProfileStoreTest {
    private val key = KeyGenerator.getInstance("AES").run { init(256); generateKey() }
    private val legacy = UUID.randomUUID().toString()
    private var legacyRead: CharArray? = null
    private var payload: String? = null
    private var writable = true
    private var legacyReadable = true
    private val original = "https://primary.example.invalid/api/sync"

    private fun store() = RelayProfileStore(
        SyncNamespace.AUTHENTICATOR, original, { true },
        { if (legacyReadable) legacy.toCharArray().also { legacyRead = it } else null },
        load = { payload },
        replace = { if (writable) payload = it; writable },
        encrypt = { data, aad ->
            Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.ENCRYPT_MODE, key)
                updateAAD(aad)
                iv + doFinal(data)
            }
        },
        decrypt = { data, aad ->
            Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, data, 0, 12))
                updateAAD(aad)
                doFinal(data, 12, data.size - 12)
            }
        }
    )

    @Test
    fun upgradesActiveLegacySettingsAndKeepsEachNodeKeyPrivateAcrossRecreation() {
        val profiles = store()
        val active = profiles.profiles().active
        assertEquals(original, active.baseUrl)
        assertTrue(active.hasAdmissionKey)
        assertNull(payload)
        val nextKey = UUID.randomUUID().toString().toCharArray()
        try {
            val saved = profiles.save(null, "backup", "https://backup.example.invalid/api/sync", nextKey)
            assertEquals(active, saved.active)
            assertTrue(requireNotNull(legacyRead).all { it.code == 0 })
            val raw = requireNotNull(payload)
            assertFalse(raw.contains(legacy))
            assertFalse(raw.contains(String(nextKey)))
            legacyReadable = false
            val secondary = saved.entries.last()
            store().activate(secondary.id)
            val copy = store().activeConnection()
            copy.use {
                assertEquals(secondary.baseUrl, it.baseUrl)
                assertArrayEquals(nextKey, it.admissionKey)
            }
            assertTrue(requireNotNull(copy.admissionKey).all { it.code == 0 })
            profiles.activate(active.id)
            store().activeConnection().use { assertEquals(legacy, String(requireNotNull(it.admissionKey))) }
            assertTrue(runCatching { profiles.delete(active.id) }.isFailure)
            assertEquals(active, profiles.delete(secondary.id).entries.single())
        } finally {
            nextKey.fill('\u0000')
        }
    }

    @Test
    fun refusesSixthNodeDuplicateAliasesAndInvalidEndpoints() {
        val store = store()
        assertTrue(runCatching { store.save(null, "alias", "$original/auth/") }.isFailure)
        assertTrue(runCatching { store.save(null, "invalid", "not a url") }.isFailure)
        for (i in 2..5) store.save(null, "Node $i", "https://n$i.example.invalid")
        assertTrue(runCatching { store.save(null, "Node 6", "https://n6.example.invalid") }.isFailure)
        assertEquals(5, store.profiles().entries.size)
    }

    @Test
    fun changingAddressOrClearingKeyDoesNotReuseOriginalCredential() {
        val store = store()
        val active = store.profiles().active
        store.save(active.id, "updated", original + "/changed")
        store.activeConnection().use { assertNull(it.admissionKey) }
        val chars = CharArray(10) { 'q' }
        try {
            store.save(active.id, "updated", original, chars)
            assertTrue(store.profiles().active.hasAdmissionKey)
            store.save(active.id, "updated", original, clearKey = true)
            store.activeConnection().use { assertNull(it.admissionKey) }
        } finally {
            chars.fill('\u0000')
        }
    }

    @Test
    fun failedWriteOrMissingHardwareKeyDoesNotReplaceConfiguration() {
        val store = store()
        legacyReadable = false
        assertTrue(runCatching { store.save(null, "unavailable", "https://example.invalid") }.isFailure)
        assertNull(payload)
        legacyReadable = true
        val state = store.save(null, "alternate", "https://example.invalid")
        writable = false
        assertTrue(runCatching { store.activate(state.entries.last().id) }.isFailure)
        assertEquals(state, store.profiles())
        payload = "{}"
        assertNull(store.displayProfile())
        assertTrue(runCatching { store.activeConnection() }.isFailure)
        assertTrue(runCatching { store.save(null, "other", original) }.isFailure)
        assertEquals("{}", payload)
    }

    @Test
    fun probeOfAnEditedAddressDoesNotUseAStoredKey() = runBlocking {
        var sent = false
        LoopbackRelayTestServer {
            sent = it.headers.containsKey("x-zt-relay-key")
            TestServerResponse.Fixed(200, body = """{"version":4,"status":"healthy","max_versions_per_vault":1}""".toByteArray())
        }.use { server ->
            val store = store()
            val result = store.probe("http://localhost:${server.port}/api/sync", store.profiles().activeId, null)
            assertTrue(result.reachable)
            assertFalse(sent)
            assertNull(legacyRead)
        }
    }
}
