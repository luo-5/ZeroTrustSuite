package net.zerotrust.sync

import kotlinx.coroutines.runBlocking
import net.zerotrust.crypto.SyncKeyStore
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Locale
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class RelayApiClientTest {

    private val fastKdf = ZeroTrustEnvelopeV3.KdfParams(
        alg = ZeroTrustEnvelopeV3.KDF_ALG_ARGON2ID,
        memoryKb = 1024,
        iterations = 1,
        parallelism = 1
    )

    @Test
    fun endpointSecurityAndRoutingValidation() {
        RelayApiClient.validateEndpointSecurity("https://relay.example.com/api/sync", allowEmulatorHost = false)
        RelayApiClient.validateEndpointSecurity("http://127.0.0.1:8088/api/sync", allowEmulatorHost = false)
        RelayApiClient.validateEndpointSecurity("http://localhost:8088/api/sync", allowEmulatorHost = false)
        RelayApiClient.validateEndpointSecurity("http://[::1]:8088/api/sync", allowEmulatorHost = false)
        RelayApiClient.validateEndpointSecurity("http://10.0.2.2:8088/api/sync", allowEmulatorHost = true)

        assertThrows(SecurityException::class.java) {
            RelayApiClient.validateEndpointSecurity("http://10.0.2.2:8088/api/sync", allowEmulatorHost = false)
        }
        assertThrows(SecurityException::class.java) {
            RelayApiClient.validateEndpointSecurity("http://relay.example.com/api/sync", allowEmulatorHost = true)
        }

        assertEquals(
            "https://relay.example.com/api/sync/v2/versions",
            RelayApiClient.resolveVersionEndpoint("https://relay.example.com/api/sync", SyncNamespace.AUTHENTICATOR, false)
        )
        assertEquals(
            "https://relay.example.com/api/sync/v2/versions",
            RelayApiClient.resolveVersionEndpoint("https://relay.example.com/api/sync/auth", SyncNamespace.AUTHENTICATOR, false)
        )
        assertEquals(
            "https://relay.example.com/api/sync/v2/notes/versions",
            RelayApiClient.resolveVersionEndpoint("https://relay.example.com/api/sync/notes", SyncNamespace.SECURE_NOTES, false)
        )
        assertEquals(
            "https://relay.example.com/api/sync/v2/notes/versions",
            RelayApiClient.resolveVersionEndpoint("https://relay.example.com/api/sync", SyncNamespace.SECURE_NOTES, false)
        )
    }

    @Test
    fun http302Redirect_isBlockedWithoutFollowingOrLeakingAuthHeaders() = runBlocking {
        val stolenEndpointHit = AtomicBoolean(false)
        var serverPort = 0
        LoopbackRelayTestServer { req ->
            when (req.path) {
                "/api/sync/pull" -> TestServerResponse.Fixed(
                    status = 302,
                    headers = mapOf("Location" to "http://127.0.0.1:$serverPort/stolen")
                )
                "/stolen" -> {
                    stolenEndpointHit.set(true)
                    TestServerResponse.Fixed(
                        status = 200,
                        body = """{"status":"ok","packet":{}}""".toByteArray(Charsets.UTF_8)
                    )
                }
                else -> TestServerResponse.Fixed(status = 404)
            }
        }.use { server ->
            serverPort = server.port
            val key = "ZT-REDIRECT-TEST-KEY-2026".toCharArray()
            val outcome = RelayApiClient.pullPacket(
                serverBaseUrl = "http://127.0.0.1:${server.port}/api/sync",
                namespace = SyncNamespace.AUTHENTICATOR,
                syncKeyChars = key
            )
            assertTrue("Expected Failure on HTTP 302, got $outcome", outcome is RelayApiClient.PullOutcome.Failure)
            val failure = outcome as RelayApiClient.PullOutcome.Failure
            assertTrue("Expected SecurityException, got ${failure.error}", failure.error is SecurityException)
            assertFalse("Redirect target must never be contacted", stolenEndpointHit.get())
        }
    }

    @Test
    fun oversizedResponseStream_over16MiB_isRejectedWithoutOom() = runBlocking {
        val chunk = ByteArray(64 * 1024) { 'A'.code.toByte() }
        LoopbackRelayTestServer { _ ->
            TestServerResponse.ChunkedStream { os ->
                try {
                    val chunksNeeded = (RelayApiClient.MAX_RESPONSE_BYTES / chunk.size) + 2
                    for (i in 0 until chunksNeeded) {
                        LoopbackRelayTestServer.writeChunk(os, chunk)
                    }
                    os.write("0\r\n\r\n".toByteArray(Charsets.US_ASCII))
                    os.flush()
                } catch (_: Exception) {
                }
            }
        }.use { server ->
            val key = "ZT-OOM-GUARD-TEST-2026".toCharArray()
            val outcome = RelayApiClient.pullPacket(
                serverBaseUrl = "http://127.0.0.1:${server.port}/api/sync",
                namespace = SyncNamespace.AUTHENTICATOR,
                syncKeyChars = key
            )
            assertTrue(outcome is RelayApiClient.PullOutcome.Failure)
            val failure = outcome as RelayApiClient.PullOutcome.Failure
            assertTrue("Expected SecurityException, got ${failure.error}", failure.error is SecurityException)
        }
    }

    @Test
    fun malformedVersionId_pathTraversalBlockedInFetchAndList() = runBlocking {
        val serverHitCount = AtomicInteger(0)
        LoopbackRelayTestServer { req ->
            if (req.path == "/api/sync/v2/versions") {
                serverHitCount.incrementAndGet()
                val evilList =
                    """{"totalVersions":1,"maxVersions":300,"versions":[{"versionId":"../../etc/passwd","serverTime":1,"clientTime":1,"sizeBytes":10}]}"""
                        .toByteArray(Charsets.UTF_8)
                TestServerResponse.Fixed(status = 200, body = evilList)
            } else {
                TestServerResponse.Fixed(status = 404)
            }
        }.use { server ->
            val key = "ZT-PATH-TRAVERSAL-TEST-2026".toCharArray()
            val baseUrl = "http://127.0.0.1:${server.port}/api/sync"

            val fetchOutcome = RelayApiClient.fetchVersionPacket(
                serverBaseUrl = baseUrl,
                versionId = "../secret",
                namespace = SyncNamespace.AUTHENTICATOR,
                syncKeyChars = key
            )
            assertTrue(fetchOutcome is RelayApiClient.VersionFetchOutcome.Failure)
            assertTrue((fetchOutcome as RelayApiClient.VersionFetchOutcome.Failure).error is SecurityException)
            assertEquals("Must block malformed versionId before hitting server", 0, serverHitCount.get())

            val listOutcome = RelayApiClient.listVersions(
                serverBaseUrl = baseUrl,
                namespace = SyncNamespace.AUTHENTICATOR,
                syncKeyChars = key
            )
            assertTrue(listOutcome is RelayApiClient.VersionListOutcome.Failure)
            assertTrue((listOutcome as RelayApiClient.VersionListOutcome.Failure).error is SecurityException)
            assertEquals(1, serverHitCount.get())
        }
    }

    @Test
    fun v3VersionedPushListFetch_withHeadersAndRelayKey_andRollbackGuard() = runBlocking {
        val versions = linkedMapOf<String, String>()
        var capturedVaultId: String? = null
        var capturedAuthToken: String? = null
        var capturedRelayKey: String? = null
        val counter = AtomicInteger(0)

        LoopbackRelayTestServer { req ->
            when {
                req.path == "/api/sync/health" -> TestServerResponse.Fixed(
                    status = 200,
                    body = """{"status":"healthy","version":4}""".toByteArray(Charsets.UTF_8)
                )
                req.path.startsWith("/api/sync/v2/notes/versions") -> {
                    capturedVaultId = req.headers[RelayApiClient.HEADER_VAULT_ID.lowercase(Locale.US)]
                    capturedAuthToken = req.headers[RelayApiClient.HEADER_AUTH_TOKEN.lowercase(Locale.US)]
                    capturedRelayKey = req.headers[RelayApiClient.HEADER_RELAY_KEY.lowercase(Locale.US)]

                    if (req.method == "POST") {
                        val idx = counter.incrementAndGet()
                        val vid = "v_20261203_010000_00$idx"
                        versions[vid] = req.body
                        val resp = JSONObject().apply {
                            put("status", "ok")
                            put("versionId", vid)
                            put("serverTime", 1700000000000L + idx)
                            put("clientTime", 1700000000000L + idx)
                            put("totalVersions", versions.size)
                            put("maxVersions", 300)
                        }.toString().toByteArray(Charsets.UTF_8)
                        TestServerResponse.Fixed(status = 200, body = resp)
                    } else if (req.path == "/api/sync/v2/notes/versions") {
                        val arr = JSONArray()
                        versions.keys.reversed().forEach { vid ->
                            arr.put(JSONObject().apply {
                                put("versionId", vid)
                                put("serverTime", 1700000000000L)
                                put("clientTime", 1700000000000L)
                                put("sizeBytes", versions[vid]!!.length)
                            })
                        }
                        val resp = JSONObject().apply {
                            put("totalVersions", versions.size)
                            put("maxVersions", 300)
                            put("versions", arr)
                        }.toString().toByteArray(Charsets.UTF_8)
                        TestServerResponse.Fixed(status = 200, body = resp)
                    } else {
                        val vid = req.path.substringAfterLast('/')
                        val stored = versions[vid]
                        if (stored == null) {
                            TestServerResponse.Fixed(
                                status = 404,
                                body = """{"error":"not found"}""".toByteArray(Charsets.UTF_8)
                            )
                        } else {
                            val resp = JSONObject().apply {
                                put("versionId", vid)
                                put("serverTime", 1700000000000L)
                                put("clientTime", 1700000000000L)
                                put("packet", JSONObject(stored))
                            }.toString().toByteArray(Charsets.UTF_8)
                            TestServerResponse.Fixed(status = 200, body = resp)
                        }
                    }
                }
                else -> TestServerResponse.Fixed(status = 404)
            }
        }.use { server ->
            val baseUrl = "http://127.0.0.1:${server.port}/api/sync"
            val syncKey = "ZT-E2E-V3-SYNC-KEY-2026".toCharArray()
            val syncKeyOrig = syncKey.clone()
            val relayKey = "admission-secret-key-99".toCharArray()
            val relayKeyOrig = relayKey.clone()

            assertTrue(RelayApiClient.checkHealth(baseUrl).getOrThrow())

            val rollbackStore = RollbackStateStore(RollbackStateStore.InMemoryStorage())
            val sync = VersionedBlindRelaySync(
                namespace = SyncNamespace.SECURE_NOTES,
                rollbackStore = rollbackStore,
                decodeJsonSnapshot = { bytes -> String(bytes, Charsets.UTF_8) }
            )

            val push1 = sync.pushNewVersion(
                serverBaseUrl = "$baseUrl/notes",
                plainJsonBytes = """{"note":"v1"}""".toByteArray(Charsets.UTF_8),
                syncKeyChars = syncKey,
                deviceId = "TestPhone",
                kdfParams = fastKdf,
                relayAdmissionKey = relayKey
            )
            assertTrue(push1 is VersionedBlindRelaySync.VersionPushResult.Success)
            assertEquals(1L, (push1 as VersionedBlindRelaySync.VersionPushResult.Success).seq)

            val vaultId = SyncKeyStore.deriveVaultId(syncKeyOrig, SyncNamespace.SECURE_NOTES.wireValue)
            assertEquals(vaultId, capturedVaultId)
            assertEquals(SyncKeyStore.deriveAuthToken(syncKeyOrig, SyncNamespace.SECURE_NOTES.wireValue), capturedAuthToken)
            assertEquals("admission-secret-key-99", capturedRelayKey)
            assertArrayEquals(syncKeyOrig, syncKey)
            assertArrayEquals(relayKeyOrig, relayKey)

            val push2 = sync.pushNewVersion(
                serverBaseUrl = "$baseUrl/notes",
                plainJsonBytes = """{"note":"v2"}""".toByteArray(Charsets.UTF_8),
                syncKeyChars = syncKey,
                deviceId = "TestPhone",
                kdfParams = fastKdf,
                relayAdmissionKey = relayKey
            )
            assertTrue(push2 is VersionedBlindRelaySync.VersionPushResult.Success)
            val p2 = push2 as VersionedBlindRelaySync.VersionPushResult.Success
            assertEquals(2L, p2.seq)

            val listRes = sync.listRecentVersions("$baseUrl/notes", syncKey, limit = 10, relayAdmissionKey = relayKey)
            val metas = (listRes as VersionedBlindRelaySync.VersionListResult.Success).versions
            assertEquals(2, metas.size)
            val metaV2 = metas[0]
            val metaV1 = metas[1]

            // Read-only comparisons must not establish a watermark, even on the first pull.
            val previewStore = RollbackStateStore(RollbackStateStore.InMemoryStorage())
            val previewSync = VersionedBlindRelaySync(
                namespace = SyncNamespace.SECURE_NOTES,
                rollbackStore = previewStore,
                decodeJsonSnapshot = { bytes -> bytes.decodeToString() }
            )
            val readOnly = previewSync.pullLatestOrHistoricalVersions(
                serverBaseUrl = "$baseUrl/notes",
                syncKeyChars = syncKey,
                selectedVersions = listOf(metaV2),
                allowHistoricalRestore = true,
                updateWatermark = false,
                relayAdmissionKey = relayKey
            ) { assertEquals(p2.cipherSha256Hex, it.cipherHash) }
            assertEquals(1, readOnly.processedCount)
            assertEquals(0L, previewStore.getState(SyncNamespace.SECURE_NOTES, vaultId).highWaterSeq)

            // Pull older v1 without allowHistoricalRestore -> blocked!
            val collectedBlocked = mutableListOf<String>()
            val rollbackPull = sync.pullLatestOrHistoricalVersions(
                serverBaseUrl = "$baseUrl/notes",
                syncKeyChars = syncKey,
                selectedVersions = listOf(metaV1),
                allowHistoricalRestore = false,
                relayAdmissionKey = relayKey
            ) { collectedBlocked.add(it.snapshot) }
            assertEquals(0, rollbackPull.processedCount)
            assertEquals(1, rollbackPull.blockedVersions.size)
            assertTrue(collectedBlocked.isEmpty())

            // Pull v2 -> idempotent AlreadyAtLatest
            val collectedLatest = mutableListOf<String>()
            val latestPull = sync.pullLatestOrHistoricalVersions(
                serverBaseUrl = "$baseUrl/notes",
                syncKeyChars = syncKey,
                selectedVersions = listOf(metaV2),
                allowHistoricalRestore = false,
                relayAdmissionKey = relayKey
            ) { collectedLatest.add(it.snapshot) }
            assertEquals(1, latestPull.processedCount)
            assertEquals(1, latestPull.skippedAlreadyAtLatestCount)
            assertEquals(listOf("""{"note":"v2"}"""), collectedLatest)

            // Explicit historical restore of v1 -> allowed AND NEVER lowers highWaterSeq!
            val collectedRestore = mutableListOf<String>()
            val restorePull = sync.pullLatestOrHistoricalVersions(
                serverBaseUrl = "$baseUrl/notes",
                syncKeyChars = syncKey,
                selectedVersions = listOf(metaV1),
                allowHistoricalRestore = true,
                relayAdmissionKey = relayKey
            ) { collectedRestore.add(it.snapshot) }
            assertEquals(1, restorePull.processedCount)
            assertEquals(0, restorePull.blockedVersions.size)
            assertEquals(listOf("""{"note":"v1"}"""), collectedRestore)

            // 水位线保持 seq=2 与 hash2 不降级，后续推送自然产生 seq=3 (prevHash=hash2)
            val stateAfterRestore = rollbackStore.getState(SyncNamespace.SECURE_NOTES, vaultId)
            assertEquals(2L, stateAfterRestore.highWaterSeq)
            assertEquals(p2.cipherSha256Hex, stateAfterRestore.lastCipherHash)

            val push3 = sync.pushNewVersion(
                serverBaseUrl = "$baseUrl/notes",
                plainJsonBytes = """{"note":"v1-restored-supersede"}""".toByteArray(Charsets.UTF_8),
                syncKeyChars = syncKey,
                deviceId = "TestPhone",
                kdfParams = fastKdf,
                relayAdmissionKey = relayKey
            )
            assertTrue(push3 is VersionedBlindRelaySync.VersionPushResult.Success)
            assertEquals(3L, (push3 as VersionedBlindRelaySync.VersionPushResult.Success).seq)
        }
    }

    @Test
    fun firstSyncOnlyTreatsConfirmedNewVaultAsEmpty() = runBlocking {
        for (ns in SyncNamespace.entries) {
            val key = java.util.UUID.randomUUID().toString().toCharArray()
            val payload = "{}".toByteArray()
            try {
                val store = RollbackStateStore(RollbackStateStore.InMemoryStorage())
                val engine = VersionedBlindRelaySync(ns, store, { it.decodeToString() })
                val packet = ZeroTrustEnvelopeV3.seal(payload, key, ns, seq = 5, kdfParams = fastKdf)
                val body = JSONObject().put("packet", JSONObject(packet)).toString().toByteArray()
                val reads = AtomicInteger()
                LoopbackRelayTestServer { req ->
                    assertTrue(req.path.endsWith("/pull"))
                    when (reads.incrementAndGet()) {
                        1 -> TestServerResponse.Fixed(status = 404)
                        2 -> TestServerResponse.Fixed(status = 503)
                        3 -> TestServerResponse.Fixed(status = 200, body = body)
                        else -> TestServerResponse.Fixed(status = 404)
                    }
                }.use { server ->
                    RelayConnection("http://localhost:${server.port}/api/sync", null).use { relay ->
                        assertEquals(null, engine.initialSnapshot(relay, key))
                        assertTrue(runCatching { engine.initialSnapshot(relay, key) }.isFailure)
                        assertEquals("{}", engine.initialSnapshot(relay, key))
                        assertTrue(runCatching { engine.initialSnapshot(relay, key) }.isFailure)
                        assertEquals(3, reads.get())
                    }
                }
            } finally {
                key.fill('\u0000')
                payload.fill(0)
            }
        }
    }
}
