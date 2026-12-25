package net.zerotrust.sync

import kotlinx.coroutines.runBlocking
import net.zerotrust.crypto.SyncKeyStore
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Wave 6 红队审计 (:core-sync) P1/P2/P3 修复专项单元测试。
 */
class Wave6SyncRedTeamFixTest {

    private val fastKdf = ZeroTrustEnvelopeV3.KdfParams(
        alg = ZeroTrustEnvelopeV3.KDF_ALG_ARGON2ID,
        memoryKb = 1024,
        iterations = 1,
        parallelism = 1
    )

    // --- 1. LegacyEnvelopeDecoder: AUTH_BACKUP_V2 彻底忽略未认证外层 deletedTombstones ---

    @Test
    fun legacyEnvelopeDecoder_ignoresOuterTombstonesForV2_andMarksV1Untrusted() {
        val authPassword = "GoldenBackupPass!2026".toCharArray()

        // 攻击者在 AUTH_BACKUP_V2 外层注入伪造 deletedTombstones
        val tamperedV2AuthJson = JSONObject().apply {
            put("magic", "ZT_AUTH_ENCRYPTED_BACKUP_V1")
            put("version", 2)
            put("salt", "MTIzNDU2Nzg5Ojs8PT4/QA==")
            put(
                "ciphertext",
                "AUFCQ0RFRkdISUpLTBdTT+PN0OqWh1gjxfrblk+yzOM7DcmCw6SpcGE0WBS61L8JSw23V4K+tz2yCtzJq8BV7SjisvuQZfsKGJIaPBRESU21hwDCHegH/3Aa9pAqTLPA4ludybX+cE3ZQQSejaV1gu6SHHr9AiRHGpGg3ztAnper+0Ed5ZACsuUljBhXerpk8pKkvox1kxEwB4sEppbVpsK0rJwguKy0Ol862jPbCjcMpAdr7UGKbvuDiQuWniYUc9qZ1zvTdyV/WuJoCBNW8TM10wMk73gXu9e4B/56TiBWP/e13k55roAfVppRO+cJQBorcGLRs/EVb90B0NwXoEPw6nM3Mw+EafkhmeV8hwHnXVlm11wC1s5BLONDcYjwjcwnPy3BEgZ/sGFVfbTuPNMj6zxnWJwL+B+1xXwxu9W8mSNkP0W5uvrR27Wfm5/KU4+9R+azjzKo0KNl3kq8uw1uU4Ixrh5VVc7GvIr+fZI4i0yiH02WPG9ZpfougmpdoylBBlYoDRDbBajaTbYZT4THi0GjF0vM+gopBDJ8Lv1anblt1I8cShXAQkT6PwBRO7p5G3mwz/FdjI3rk6bHhKIj82ZIIl0Da/Eu2ZyNrEicLUbKeBxUvQO1inwMuAg4f4/n7qcVhnv0foszzI5vazoQHhkFT/A5TI8gKtqhhPwrroFzoDVvuUGqEQ=="
            )
            put("timestamp", 1700000000000L)
            put("deletedTombstones", JSONArray().put("sha256:attacker_injected_victim"))
        }.toString()

        LegacyEnvelopeDecoder.decode(tamperedV2AuthJson, authPassword, SyncNamespace.AUTHENTICATOR).use { decoded ->
            assertEquals(LegacyEnvelopeDecoder.SourceFormat.AUTH_BACKUP_V2, decoded.sourceFormat)
            assertTrue("V2 必须彻底忽略未认证外层 deletedTombstones", decoded.legacyOuterTombstones.isEmpty())
            assertTrue(decoded.untrustedOuterTombstones.isEmpty())
        }

        // V1 离线包保留兼容字段，但明确标记 isOuterTombstonesAuthenticated = false
        val v1AuthJson = JSONObject().apply {
            put("magic", "ZT_AUTH_ENCRYPTED_BACKUP_V1")
            put("version", 1)
            put("salt", "ERITFBUWFxgZGhscHR4fIA==")
            put(
                "ciphertext",
                "ASEiIyQlJicoKSorLJydzgFPc76W74hSsxj2uhoBcmPnacATlOCPrJcaSYxQaWZJP2NvlZ9dRs+0ebZXwUaHew3oNdh5HMLF+0exvF8nUIL3vKkDMQLIsrOi1LH8WCIbsQy9+C5XK4jpgDjUPwWDB4k7HtJsdoQkMjILVm3HqWwtCAC7doJjSFSGrlA7RLgmhZrA2lzpmnD1+Kdhgma+5Z9/4gZpbdKGwpA="
            )
            put("deletedTombstones", JSONArray().put("sha256:deadbeef"))
        }.toString()

        LegacyEnvelopeDecoder.decode(v1AuthJson, authPassword, SyncNamespace.AUTHENTICATOR).use { decoded ->
            assertEquals(LegacyEnvelopeDecoder.SourceFormat.AUTH_BACKUP_V1, decoded.sourceFormat)
            assertFalse(decoded.isOuterTombstonesAuthenticated)
            assertEquals(setOf("sha256:deadbeef"), decoded.untrustedOuterTombstones)
        }
    }

    // --- 2. ZeroTrustEnvelopeV3: 收紧 DoS 上界 + strict Base64/Int/Armor/deviceId ---

    @Test
    fun envelopeV3_tightenedDosCapsAndStrictParsing() {
        val key = "ZT-STRICT-V3-KEY-2026".toCharArray()
        val sealed = ZeroTrustEnvelopeV3.seal(
            plainBytes = """{"ok":1}""".toByteArray(Charsets.UTF_8),
            syncKeyChars = key,
            namespace = SyncNamespace.SECURE_NOTES,
            seq = 1L,
            deviceId = "CleanDevice",
            kdfParams = fastKdf
        )

        fun assertRejected(mutator: (JSONObject) -> Unit) {
            val obj = JSONObject(sealed)
            mutator(obj)
            assertThrows(SecurityException::class.java) {
                ZeroTrustEnvelopeV3.open(obj.toString(), key)
            }
        }

        // 收紧后的 Argon2id 上界 (131072 KiB, t<=8, p<=8, m*t <= 524_288)
        assertRejected { it.getJSONObject("kdf").put("m", 131073) }
        assertRejected { it.getJSONObject("kdf").put("t", 9) }
        assertRejected { it.getJSONObject("kdf").put("p", 9) }
        assertRejected {
            it.getJSONObject("kdf").put("m", 131072)
            it.getJSONObject("kdf").put("t", 5) // 131072 * 5 = 655_360 > 524_288
        }

        // strict Base64 拒绝空白符或竖线注入
        assertRejected {
            val s = it.getString("salt")
            it.put("salt", " $s|")
        }
        assertRejected {
            val c = it.getString("ciphertext")
            it.put("ciphertext", "$c\n")
        }

        // strict 整型校验拒绝字符串/浮点数隐式强转
        assertRejected { it.put("version", "3") }
        assertRejected { it.put("seq", 3.9) }
        assertRejected { it.getJSONObject("kdf").put("m", "1024") }

        // deviceId 拒绝控制字符
        assertThrows(SecurityException::class.java) {
            ZeroTrustEnvelopeV3.seal(
                plainBytes = "x".toByteArray(),
                syncKeyChars = key,
                namespace = SyncNamespace.SECURE_NOTES,
                deviceId = "Bad\nDevice",
                kdfParams = fastKdf
            )
        }
        assertRejected { it.put("deviceId", "Bad\u0007Device") }

        // 严格 PEM 装甲提取：preamble 含 `{}` 不影响解析；缺失 footer 或尾部垃圾必须拒绝
        val armoredWithBracesInPreamble = buildString {
            appendLine(ZeroTrustEnvelopeV3.ARMOR_HEADER)
            appendLine("Format: ${ZeroTrustEnvelopeV3.MAGIC}")
            appendLine("Note: {not-json-body}")
            appendLine()
            appendLine(sealed)
            appendLine(ZeroTrustEnvelopeV3.ARMOR_FOOTER)
        }
        ZeroTrustEnvelopeV3.open(armoredWithBracesInPreamble, key, SyncNamespace.SECURE_NOTES).use { opened ->
            assertEquals("""{"ok":1}""", String(opened.plainBytes, Charsets.UTF_8))
        }

        val missingFooter = "${ZeroTrustEnvelopeV3.ARMOR_HEADER}\n\n$sealed"
        assertThrows(IllegalArgumentException::class.java) {
            ZeroTrustEnvelopeV3.extractJsonSubstring(missingFooter)
        }
    }

    // --- 3. RelayApiClient: URL userInfo/query/fragment、Header CRLF、\z、脱敏截断与 versionId 一致性 ---

    @Test
    fun relayApiClient_blocksUrlPartsHeaderInjectionAndMismatchedReturnedVersionId() = runBlocking {
        // URL userInfo / query / fragment 拦截
        assertThrows(SecurityException::class.java) {
            RelayApiClient.validateEndpointSecurity("https://user:pass@relay.example.com/api/sync", false)
        }
        assertThrows(SecurityException::class.java) {
            RelayApiClient.validateEndpointSecurity("https://relay.example.com/api/sync?x=1", false)
        }
        assertThrows(SecurityException::class.java) {
            RelayApiClient.validateEndpointSecurity("https://relay.example.com/api/sync#frag", false)
        }

        // VERSION_ID_REGEX 锚定 \z，拒绝尾随换行
        assertThrows(SecurityException::class.java) {
            RelayApiClient.validateVersionId("v_20261203_010000_001\n")
        }

        // 服务端测试：大体积含控制字符错误体脱敏截断 + fetch returnedVersionId 不一致拦截 + Header CRLF 拦截
        val hugeEvilBody = ("\u0000\r\n" + "X".repeat(5000)).toByteArray(Charsets.UTF_8)
        LoopbackRelayTestServer { req ->
            when {
                req.path == "/api/sync/pull" -> TestServerResponse.Fixed(status = 500, body = hugeEvilBody)
                req.path.startsWith("/api/sync/v2/versions/") -> {
                    val body = JSONObject().apply {
                        put("versionId", "v_20261203_010000_999") // 与请求的 001 不一致！
                        put("serverTime", 1700000000000L)
                        put("clientTime", 1700000000000L)
                        put("packet", JSONObject())
                    }.toString().toByteArray(Charsets.UTF_8)
                    TestServerResponse.Fixed(status = 200, body = body)
                }
                else -> TestServerResponse.Fixed(status = 404)
            }
        }.use { server ->
            val baseUrl = "http://127.0.0.1:${server.port}/api/sync"
            val key = "ZT-RELAY-FIX-TEST-2026".toCharArray()

            // Header CRLF 注入在发包前即被拦截
            val badUa = RelayApiClient.pullPacket(baseUrl, SyncNamespace.AUTHENTICATOR, key, userAgent = "UA\r\nX-Evil: 1")
            assertTrue(badUa is RelayApiClient.PullOutcome.Failure && badUa.error is SecurityException)

            val badKey = RelayApiClient.pullPacket(
                baseUrl, SyncNamespace.AUTHENTICATOR, key, relayAdmissionKey = "key\nEvil: 1".toCharArray()
            )
            assertTrue(badKey is RelayApiClient.PullOutcome.Failure && badKey.error is SecurityException)

            // 异常体必须脱敏去控制字符并截断 (<= 256 字符摘要)
            val errPull = RelayApiClient.pullPacket(baseUrl, SyncNamespace.AUTHENTICATOR, key) as RelayApiClient.PullOutcome.Failure
            val errMsg = errPull.error.message.orEmpty()
            assertTrue("错误消息应显著截断，实际长度=${errMsg.length}", errMsg.length < 320)
            assertFalse(errMsg.contains('\u0000'))
            assertFalse(errMsg.contains('\r'))
            assertFalse(errMsg.contains('\n'))

            // fetchVersionPacket 校验 returnedVersionId == requested versionId
            val mismatch = RelayApiClient.fetchVersionPacket(
                serverBaseUrl = baseUrl,
                versionId = "v_20261203_010000_001",
                namespace = SyncNamespace.AUTHENTICATOR,
                syncKeyChars = key
            )
            assertTrue(mismatch is RelayApiClient.VersionFetchOutcome.Failure)
            assertTrue((mismatch as RelayApiClient.VersionFetchOutcome.Failure).error is SecurityException)
        }
    }

    // --- 4. VersionedBlindRelaySync: newest-first 批次不自阻断 + 默认忽略不可信 V1 外层墓碑 ---

    @Test
    fun versionedSync_newestFirstBatchDoesNotSelfBlock_andDropsUntrustedV1OuterTombstones() = runBlocking {
        val key = "ZT-BATCH-TEST-KEY-2026".toCharArray()
        val env1 = ZeroTrustEnvelopeV3.seal(
            plainBytes = """{"v":1}""".toByteArray(),
            syncKeyChars = key,
            namespace = SyncNamespace.SECURE_NOTES,
            seq = 1L,
            prevHash = ZeroTrustEnvelopeV3.GENESIS_PREV_HASH,
            kdfParams = fastKdf
        )
        val hash1 = ZeroTrustEnvelopeV3.extractPlainMetadata(env1).cipherSha256Hex
        val env2 = ZeroTrustEnvelopeV3.seal(
            plainBytes = """{"v":2}""".toByteArray(),
            syncKeyChars = key,
            namespace = SyncNamespace.SECURE_NOTES,
            seq = 2L,
            prevHash = hash1,
            kdfParams = fastKdf
        )
        val hash2 = ZeroTrustEnvelopeV3.extractPlainMetadata(env2).cipherSha256Hex

        val packets = mapOf(
            "v_20261203_010000_001" to env1,
            "v_20261203_010000_002" to env2
        )

        LoopbackRelayTestServer { req ->
            val vid = req.path.substringAfterLast('/')
            val pkt = packets[vid]
            if (pkt != null) {
                val body = JSONObject().apply {
                    put("versionId", vid)
                    put("serverTime", 1700000000000L)
                    put("clientTime", 1700000000000L)
                    put("packet", JSONObject(pkt))
                }.toString().toByteArray(Charsets.UTF_8)
                TestServerResponse.Fixed(status = 200, body = body)
            } else {
                TestServerResponse.Fixed(status = 404)
            }
        }.use { server ->
            val store = RollbackStateStore(RollbackStateStore.InMemoryStorage())
            val sync = VersionedBlindRelaySync(
                namespace = SyncNamespace.SECURE_NOTES,
                rollbackStore = store,
                decodeJsonSnapshot = { String(it, Charsets.UTF_8) }
            )
            // 按 newest-first 顺序拉取 [v2, v1] -> 两者均应成功处理，且最终水位线统一推进到 seq=2
            val metas = listOf(
                RelayApiClient.RemoteVersionMeta("v_20261203_010000_002", 2L, 2L, 100L),
                RelayApiClient.RemoteVersionMeta("v_20261203_010000_001", 1L, 1L, 100L)
            )
            val snapshots = mutableListOf<String>()
            val outcome = sync.pullLatestOrHistoricalVersions(
                serverBaseUrl = "http://127.0.0.1:${server.port}/api/sync",
                syncKeyChars = key,
                selectedVersions = metas,
                allowHistoricalRestore = false,
                updateWatermark = true
            ) { snapshots.add(it.snapshot) }

            assertEquals(2, outcome.processedCount)
            assertTrue(outcome.blockedVersions.isEmpty())
            assertEquals(listOf("""{"v":2}""", """{"v":1}"""), snapshots)

            val vaultId = SyncKeyStore.deriveVaultId(key, SyncNamespace.SECURE_NOTES.wireValue)
            val finalState = store.getState(SyncNamespace.SECURE_NOTES, vaultId)
            assertEquals(2L, finalState.highWaterSeq)
            assertEquals(hash2, finalState.lastCipherHash)
        }

        // 同时验证中继拉取 Legacy Auth V1 时默认不将未认证外层 deletedTombstones 注入 legacyOuterTombstones
        val authPassword = "GoldenBackupPass!2026".toCharArray()
        val v1AuthPacket = JSONObject().apply {
            put("magic", "ZT_AUTH_ENCRYPTED_BACKUP_V1")
            put("version", 1)
            put("salt", "ERITFBUWFxgZGhscHR4fIA==")
            put(
                "ciphertext",
                "ASEiIyQlJicoKSorLJydzgFPc76W74hSsxj2uhoBcmPnacATlOCPrJcaSYxQaWZJP2NvlZ9dRs+0ebZXwUaHew3oNdh5HMLF+0exvF8nUIL3vKkDMQLIsrOi1LH8WCIbsQy9+C5XK4jpgDjUPwWDB4k7HtJsdoQkMjILVm3HqWwtCAC7doJjSFSGrlA7RLgmhZrA2lzpmnD1+Kdhgma+5Z9/4gZpbdKGwpA="
            )
            put("deletedTombstones", JSONArray().put("sha256:relay_injected_tombstone"))
        }
        LoopbackRelayTestServer { _ ->
            val body = JSONObject().apply {
                put("versionId", "v_20261203_010000_001")
                put("serverTime", 1700000000000L)
                put("clientTime", 1700000000000L)
                put("packet", v1AuthPacket)
            }.toString().toByteArray(Charsets.UTF_8)
            TestServerResponse.Fixed(status = 200, body = body)
        }.use { server ->
            val store = RollbackStateStore(RollbackStateStore.InMemoryStorage())
            val authSync = VersionedBlindRelaySync(
                namespace = SyncNamespace.AUTHENTICATOR,
                rollbackStore = store,
                decodeJsonSnapshot = { String(it, Charsets.UTF_8) }
            )
            val delivered = mutableListOf<VersionedBlindRelaySync.DecryptedVersion<String>>()
            val meta = RelayApiClient.RemoteVersionMeta("v_20261203_010000_001", 1L, 1L, 100L)
            authSync.pullLatestOrHistoricalVersions(
                serverBaseUrl = "http://127.0.0.1:${server.port}/api/sync",
                syncKeyChars = authPassword,
                selectedVersions = listOf(meta)
            ) { delivered.add(it) }
            assertEquals(1, delivered.size)
            assertTrue("中继拉取默认禁止自动信任 V1 未认证外层删除墓碑", delivered[0].legacyOuterTombstones.isEmpty())
            assertEquals(setOf("sha256:relay_injected_tombstone"), delivered[0].untrustedLegacyOuterTombstones)
        }
    }
}
