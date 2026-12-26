package net.zerotrust.sync

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RelayStatusTest {
    private val namespace = SyncNamespace.AUTHENTICATOR

    @Test
    fun mapsRelayStatusWithoutEchoingServerBody() = runBlocking {
        val cases = mapOf(401 to "认证", 403 to "拒绝", 413 to "过大", 429 to "频繁", 507 to "配额", 500 to "异常")
        for ((code, hint) in cases) {
            LoopbackRelayTestServer {
                TestServerResponse.Fixed(status = code, body = "internal detail".toByteArray())
            }.use { server ->
                val url = "http://localhost:${server.port}/api/sync"
                val result = RelayApiClient.listVersions(url, namespace) as RelayApiClient.VersionListOutcome.Failure
                assertEquals(code, result.httpCode)
                val message = result.error.message.orEmpty()
                assertTrue(message, hint in message)
                assertFalse("internal detail" in message)
            }
        }
    }

    @Test
    fun missingVersionAndEmptyVaultStayDistinct() = runBlocking {
        LoopbackRelayTestServer { TestServerResponse.Fixed(status = 404) }.use { server ->
            val url = "http://localhost:${server.port}/api/sync"
            assertEquals(RelayApiClient.PullOutcome.EmptyVault, RelayApiClient.pullPacket(url, namespace))
            assertEquals(RelayApiClient.VersionFetchOutcome.NotFound,
                RelayApiClient.fetchVersionPacket(url, "v_20261201_000000_001", namespace))
            assertTrue(RelayApiClient.listVersions(url, namespace) is RelayApiClient.VersionListOutcome.Failure)
        }
    }

    @Test
    fun incompleteVersionListingDoesNotTriggerInitialUpload() = runBlocking {
        LoopbackRelayTestServer {
            TestServerResponse.Fixed(status = 200, body = """{"totalVersions":2}""".toByteArray())
        }.use { server ->
            val result = RelayApiClient.listVersions("http://localhost:${server.port}/api/sync", namespace)
            assertTrue(result is RelayApiClient.VersionListOutcome.Failure)
        }
    }

    @Test
    fun failedPushDoesNotAdvanceSequenceOrReplaceLastHash() = runBlocking {
        val store = RollbackStateStore(RollbackStateStore.InMemoryStorage())
        val sync = VersionedBlindRelaySync(namespace, store, { Unit })
        val key = net.zerotrust.crypto.SyncKeyStore.generateRandomSyncKeyChars()
        val data = "{}".toByteArray()
        try {
            val id = net.zerotrust.crypto.SyncKeyStore.deriveVaultId(key, namespace.wireValue)
            store.recordAccepted(namespace, id, 5L, "a".repeat(64))
            val before = store.getState(namespace, id)
            LoopbackRelayTestServer { TestServerResponse.Fixed(status = 507) }.use { server ->
                val result = sync.pushNewVersion(
                    "http://localhost:${server.port}/api/sync", data, key,
                    kdfParams = ZeroTrustEnvelopeV3.KdfParams(memoryKb = 1024, iterations = 1, parallelism = 1)
                )
                assertTrue(result is VersionedBlindRelaySync.VersionPushResult.Failure)
                assertEquals(before, store.getState(namespace, id))
            }
        } finally {
            key.fill(0.toChar())
            data.fill(0)
        }
    }
}
