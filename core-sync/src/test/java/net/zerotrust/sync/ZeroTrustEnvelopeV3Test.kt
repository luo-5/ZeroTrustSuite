package net.zerotrust.sync

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Base64

class ZeroTrustEnvelopeV3Test {

    private val fastKdf = ZeroTrustEnvelopeV3.KdfParams(
        alg = ZeroTrustEnvelopeV3.KDF_ALG_ARGON2ID,
        memoryKb = 1024,
        iterations = 1,
        parallelism = 1
    )

    @Test
    fun sealAndOpen_roundTrip_andWipeZeroizesPlaintext() {
        val key = "ZT-TEST-V3-KEY-1234-5678".toCharArray()
        val plaintext = """{"accounts":[{"id":"a1","name":"alice"}]}""".toByteArray(Charsets.UTF_8)
        val prevHash = "a".repeat(64)
        // Frozen JVM output for the same values, also consumed by tools/test_zt_recovery_cli.py.
        val frozen = requireNotNull(javaClass.getResourceAsStream("/golden_auth_v3.json"))
            .bufferedReader().use { it.readText() }
        ZeroTrustEnvelopeV3.open(frozen, key, SyncNamespace.AUTHENTICATOR).use { sample ->
            assertArrayEquals(plaintext, sample.plainBytes)
            assertEquals(7L, sample.seq)
            assertEquals(prevHash, sample.prevHash)
        }

        val sealedJson = ZeroTrustEnvelopeV3.seal(
            plainBytes = plaintext,
            syncKeyChars = key,
            namespace = SyncNamespace.AUTHENTICATOR,
            seq = 7L,
            prevHash = prevHash,
            timestamp = 1700000123456L,
            deviceId = "Pixel-9-Pro",
            kdfParams = fastKdf
        )

        assertTrue(ZeroTrustEnvelopeV3.isV3Envelope(sealedJson))
        val meta = ZeroTrustEnvelopeV3.extractPlainMetadata(sealedJson)
        assertEquals(SyncNamespace.AUTHENTICATOR, meta.namespace)
        assertEquals(7L, meta.seq)
        assertEquals(prevHash, meta.prevHash)
        assertEquals(1700000123456L, meta.timestamp)
        assertEquals("Pixel-9-Pro", meta.deviceId)
        assertEquals(fastKdf, meta.kdf)
        assertEquals(64, meta.cipherSha256Hex.length)

        val opened = ZeroTrustEnvelopeV3.open(
            rawJsonOrArmored = sealedJson,
            syncKeyChars = key,
            expectedNamespace = SyncNamespace.AUTHENTICATOR
        )
        assertArrayEquals(plaintext, opened.plainBytes)
        assertEquals(SyncNamespace.AUTHENTICATOR, opened.namespace)
        assertEquals(7L, opened.seq)
        assertEquals(prevHash, opened.prevHash)
        assertEquals(meta.cipherSha256Hex, opened.cipherSha256Hex)
        assertEquals(1700000123456L, opened.timestamp)
        assertEquals("Pixel-9-Pro", opened.deviceId)

        // Verify computeCipherSha256Hex(b64) matches decoded bytes hash
        val root = JSONObject(sealedJson)
        assertEquals(
            opened.cipherSha256Hex,
            ZeroTrustEnvelopeV3.computeCipherSha256Hex(root.getString("ciphertext"))
        )

        opened.wipe()
        assertTrue(opened.plainBytes.all { it == 0.toByte() })

        // Wrong expected namespace must fail
        assertThrows(SecurityException::class.java) {
            ZeroTrustEnvelopeV3.open(
                rawJsonOrArmored = sealedJson,
                syncKeyChars = key,
                expectedNamespace = SyncNamespace.SECURE_NOTES
            )
        }

        // Wrong key must fail AEAD
        assertThrows(SecurityException::class.java) {
            ZeroTrustEnvelopeV3.open(
                rawJsonOrArmored = sealedJson,
                syncKeyChars = "ZT-WRONG-KEY-9999".toCharArray(),
                expectedNamespace = SyncNamespace.AUTHENTICATOR
            )
        }
    }

    @Test
    fun open_detectsAadTamperingOnEveryOuterHeaderField() {
        val key = "ZT-AAD-TAMPER-TEST-KEY-2026".toCharArray()
        val plaintext = """{"notes":[{"id":"n1","title":"Top Secret"}]}""".toByteArray(Charsets.UTF_8)

        val sealed = ZeroTrustEnvelopeV3.seal(
            plainBytes = plaintext,
            syncKeyChars = key,
            namespace = SyncNamespace.SECURE_NOTES,
            seq = 3L,
            prevHash = ZeroTrustEnvelopeV3.GENESIS_PREV_HASH,
            timestamp = 1700000555000L,
            deviceId = "Device-A",
            kdfParams = fastKdf
        )

        fun tamperAndExpectFailure(label: String, mutator: (JSONObject) -> Unit) {
            val mutated = JSONObject(sealed)
            mutator(mutated)
            assertThrows("Expected AEAD/validation failure when tampering $label", SecurityException::class.java) {
                ZeroTrustEnvelopeV3.open(mutated.toString(), key)
            }
        }

        tamperAndExpectFailure("namespace") { it.put("namespace", SyncNamespace.AUTHENTICATOR.wireValue) }
        tamperAndExpectFailure("kdf.m") { it.getJSONObject("kdf").put("m", 2048) }
        tamperAndExpectFailure("kdf.t") { it.getJSONObject("kdf").put("t", 2) }
        tamperAndExpectFailure("kdf.p") { it.getJSONObject("kdf").put("p", 2) }
        tamperAndExpectFailure("salt") {
            val altSalt = Base64.getEncoder().encodeToString(ByteArray(16) { 0x5A })
            it.put("salt", altSalt)
        }
        tamperAndExpectFailure("seq") { it.put("seq", 4L) }
        tamperAndExpectFailure("prevHash") { it.put("prevHash", "b".repeat(64)) }
        tamperAndExpectFailure("timestamp") { it.put("timestamp", 1700000555001L) }
        tamperAndExpectFailure("deviceId") { it.put("deviceId", "Device-B") }
        tamperAndExpectFailure("ciphertext bitflip") {
            val ct = Base64.getDecoder().decode(it.getString("ciphertext"))
            ct[ct.size - 1] = (ct[ct.size - 1].toInt() xor 0x01).toByte()
            it.put("ciphertext", Base64.getEncoder().encodeToString(ct))
        }
        tamperAndExpectFailure("ciphertext version downgrade 0x02->0x01") {
            val ct = Base64.getDecoder().decode(it.getString("ciphertext"))
            ct[0] = 0x01
            it.put("ciphertext", Base64.getEncoder().encodeToString(ct))
        }
    }

    @Test
    fun open_rejectsKdfDosAndSaltOutOfBoundsParametersBeforeKeyDerivation() {
        val key = "ZT-DOS-GUARD-TEST-2026".toCharArray()
        val sealed = ZeroTrustEnvelopeV3.seal(
            plainBytes = "hello".toByteArray(Charsets.UTF_8),
            syncKeyChars = key,
            namespace = SyncNamespace.AUTHENTICATOR,
            kdfParams = fastKdf
        )

        fun assertRejected(mutator: (JSONObject) -> Unit) {
            val obj = JSONObject(sealed)
            mutator(obj)
            assertThrows(SecurityException::class.java) {
                ZeroTrustEnvelopeV3.open(obj.toString(), key)
            }
        }

        assertRejected { it.getJSONObject("kdf").put("alg", "pbkdf2") }
        assertRejected { it.getJSONObject("kdf").put("m", 512) }
        assertRejected { it.getJSONObject("kdf").put("m", 524288) }
        assertRejected { it.getJSONObject("kdf").put("t", 0) }
        assertRejected { it.getJSONObject("kdf").put("t", 21) }
        assertRejected { it.getJSONObject("kdf").put("p", 0) }
        assertRejected { it.getJSONObject("kdf").put("p", 17) }
        assertRejected { it.put("salt", Base64.getEncoder().encodeToString(ByteArray(8))) }
        assertRejected { it.put("salt", Base64.getEncoder().encodeToString(ByteArray(65))) }
        assertRejected { it.put("seq", -1L) }
        assertRejected { it.put("prevHash", "not-a-valid-hash") }
    }

    @Test
    fun sealArmored_andOpen_roundTripsPemFormat() {
        val key = "ZT-ARMOR-V3-KEY-2026".toCharArray()
        val payload = """{"test":"armored-v3-中文"}""".toByteArray(Charsets.UTF_8)

        val armored = ZeroTrustEnvelopeV3.sealArmored(
            plainBytes = payload,
            syncKeyChars = key,
            namespace = SyncNamespace.SECURE_NOTES,
            seq = 2L,
            prevHash = "c".repeat(64),
            timestamp = 1700000999000L,
            deviceId = "Armored-Phone",
            kdfParams = fastKdf
        )

        assertTrue(armored.contains(ZeroTrustEnvelopeV3.ARMOR_HEADER))
        assertTrue(armored.contains(ZeroTrustEnvelopeV3.ARMOR_FOOTER))
        assertTrue(ZeroTrustEnvelopeV3.isV3Envelope(armored))

        ZeroTrustEnvelopeV3.open(armored, key, SyncNamespace.SECURE_NOTES).use { opened ->
            assertArrayEquals(payload, opened.plainBytes)
            assertEquals(2L, opened.seq)
            assertEquals("c".repeat(64), opened.prevHash)
        }
    }

    @Test
    fun legacyEnvelopeDecoder_decodesWave0GoldenV1V2AuthAndV1NotesAndV3() {
        // 1. Wave 0 Golden Vector: Auth V1 (.ztbak with outer deletedTombstones + inner JSONArray)
        val authPassword = "GoldenBackupPass!2026".toCharArray()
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

        assertFalse(ZeroTrustEnvelopeV3.isV3Envelope(v1AuthJson))
        LegacyEnvelopeDecoder.decode(v1AuthJson, authPassword, SyncNamespace.AUTHENTICATOR).use { decoded ->
            assertEquals(LegacyEnvelopeDecoder.SourceFormat.AUTH_BACKUP_V1, decoded.sourceFormat)
            assertEquals(0L, decoded.seq)
            assertEquals(setOf("sha256:deadbeef"), decoded.legacyOuterTombstones)
            val arr = JSONArray(String(decoded.plainJsonBytes, Charsets.UTF_8))
            assertEquals(1, arr.length())
            assertEquals("v1-acc-1", arr.getJSONObject(0).getString("id"))
        }

        // Cross-namespace rejection for Auth backup under SECURE_NOTES
        assertThrows(SecurityException::class.java) {
            LegacyEnvelopeDecoder.decode(v1AuthJson, authPassword, SyncNamespace.SECURE_NOTES)
        }

        // 2. Wave 0 Golden Vector: Auth V2 (.ztbak with inner {accounts, deletedTombstones})
        val v2AuthJson = JSONObject().apply {
            put("magic", "ZT_AUTH_ENCRYPTED_BACKUP_V1")
            put("version", 2)
            put("salt", "MTIzNDU2Nzg5Ojs8PT4/QA==")
            put(
                "ciphertext",
                "AUFCQ0RFRkdISUpLTBdTT+PN0OqWh1gjxfrblk+yzOM7DcmCw6SpcGE0WBS61L8JSw23V4K+tz2yCtzJq8BV7SjisvuQZfsKGJIaPBRESU21hwDCHegH/3Aa9pAqTLPA4ludybX+cE3ZQQSejaV1gu6SHHr9AiRHGpGg3ztAnper+0Ed5ZACsuUljBhXerpk8pKkvox1kxEwB4sEppbVpsK0rJwguKy0Ol862jPbCjcMpAdr7UGKbvuDiQuWniYUc9qZ1zvTdyV/WuJoCBNW8TM10wMk73gXu9e4B/56TiBWP/e13k55roAfVppRO+cJQBorcGLRs/EVb90B0NwXoEPw6nM3Mw+EafkhmeV8hwHnXVlm11wC1s5BLONDcYjwjcwnPy3BEgZ/sGFVfbTuPNMj6zxnWJwL+B+1xXwxu9W8mSNkP0W5uvrR27Wfm5/KU4+9R+azjzKo0KNl3kq8uw1uU4Ixrh5VVc7GvIr+fZI4i0yiH02WPG9ZpfougmpdoylBBlYoDRDbBajaTbYZT4THi0GjF0vM+gopBDJ8Lv1anblt1I8cShXAQkT6PwBRO7p5G3mwz/FdjI3rk6bHhKIj82ZIIl0Da/Eu2ZyNrEicLUbKeBxUvQO1inwMuAg4f4/n7qcVhnv0foszzI5vazoQHhkFT/A5TI8gKtqhhPwrroFzoDVvuUGqEQ=="
            )
            put("timestamp", 1700000000000L)
        }.toString()

        LegacyEnvelopeDecoder.decode(v2AuthJson, authPassword, SyncNamespace.AUTHENTICATOR).use { decoded ->
            assertEquals(LegacyEnvelopeDecoder.SourceFormat.AUTH_BACKUP_V2, decoded.sourceFormat)
            val inner = JSONObject(String(decoded.plainJsonBytes, Charsets.UTF_8))
            assertEquals(2, inner.getJSONArray("accounts").length())
            assertEquals(2, inner.getJSONArray("deletedTombstones").length())
        }

        // 3. Wave 0 Golden Vector: Notes V1 PEM-armored SyncPacket with inner {notes, deleted_ids}
        val notesKey = "ZT-ABCD-EFGH-2345-6789-WXYZ".toCharArray()
        val notesPayloadB64 =
            "eyJzYWx0IjoiY1hKemRIVjJkM2g1ZW50OGZYNS9nQT09IiwiY2lwaGVyIjoiQVlHQ2c0U0Zob2VJaVlxTGpJWk5GQVNBbVVhcUx3dFF6RWhmUWpWcERoUGJsQjBsN0NlU1pGMjlrbEJaNWhEdnMwcWFwTGZRQUg5M1BNcXpGbUZjZllSVUhEWEkyWXFNcXgzbHJmZjJaZnAzdHB1bVpFZjVOTlV4dHNSRzVOeXkrOWU2T1NnRDh0WG5Ob2hSWGNVQjF2c2hiSm14VjE4OFF1bHBsRTI3dXZUajBkT21pTGxIQ3dvMERoKzdSME8wT2hseEdxd0NCeVFNa0Q5aml2QmFEOW02V0tlMUlsenJodG1hNHZpalRNdHc2NEFSblo5M29uZlFSaVVRU0VxakNzUVBwd2k4TkVnMXN1ZkE4QTlrVkhabzlvb2RMRllleUZMcDJSLyt0Sk1mUFJuMTdnSlF5KzM3aWhoeEhua0lmWWp0V1RXRjBXdWxjYjlHZUNnZG9oQWZmSGxNd1BJdXNZblVJUHZWSFMxQWxObmR4b2piRkhKcWRyMG9Ubldrak12ZWNLR0prdGRwUmtOcC9BdWVDV1c3MG51aGxvWXdkSE1MckgwbDF4TUlqQ0lhQW5ZZmE4TkNPaE5OS2xYQ2tVQ2E1bjVqdUprMGhaaldwWGhpeURBaTFjakIwNVUwUjJhOFpaSXZwejB2blZPV3NHazVSa3h3S2JoQmRwNk9sYUZXaDFtNXJndG5PZFBsOWp1dm5yWGhyUE44L0xkVlA2V2xKUW1qZkhkY0J3UHhIeE5jR0t3RlBBY3ZpdDJBNXp2YmxjUU92OEl6aGVYbEQ1UzhyMFRzV0FWeTEzdERuQ2Y3aFkvYm1DaFVtWllYeDZEVmF5ZVJEeHNPaytWMkIrZ0ZYZ3lQdWVrR0ZwUTY1L2pYYkw2ZWFaZ1Q4ZW4vUEhyUzErRm5jZXMrUmc5V0dFZ1l4NlV5ZTA5R3NYUmxKNHIvclpQS2V6bzUifQ=="
        val notesChecksum = "397eb44fd47285069f3aefe752c58ca2d9c9af8bc107e3e067c03c66969e98ed"
        val notesPacketJson = JSONObject().apply {
            put("version", 1)
            put("deviceId", "Golden-Device-V1")
            put("timestamp", 1700000200000L)
            put("payload", notesPayloadB64)
            put("checksum", notesChecksum)
        }.toString(2)
        val armoredNotes = buildString {
            appendLine("-----BEGIN ZEROTRUST ENCRYPTED NOTES VAULT-----")
            appendLine("Version: 1.0")
            appendLine()
            appendLine(notesPacketJson)
            appendLine("-----END ZEROTRUST ENCRYPTED NOTES VAULT-----")
        }

        LegacyEnvelopeDecoder.decode(armoredNotes, notesKey, SyncNamespace.SECURE_NOTES).use { decoded ->
            assertEquals(LegacyEnvelopeDecoder.SourceFormat.NOTES_SYNC_PACKET_V1, decoded.sourceFormat)
            assertEquals("Golden-Device-V1", decoded.deviceId)
            val inner = JSONObject(String(decoded.plainJsonBytes, Charsets.UTF_8))
            assertEquals("note-v1-b", inner.getJSONArray("notes").getJSONObject(0).getString("id"))
            assertEquals(2, inner.getJSONArray("deleted_ids").length())
        }

        // Tampered Notes checksum must fail with SecurityException
        val tamperedNotesJson = JSONObject(notesPacketJson).put("checksum", "0".repeat(64)).toString()
        assertThrows(SecurityException::class.java) {
            LegacyEnvelopeDecoder.decode(tamperedNotesJson, notesKey, SyncNamespace.SECURE_NOTES)
        }

        // 4. V3 via LegacyEnvelopeDecoder
        val v3Json = ZeroTrustEnvelopeV3.seal(
            plainBytes = """{"ok":true}""".toByteArray(Charsets.UTF_8),
            syncKeyChars = notesKey,
            namespace = SyncNamespace.SECURE_NOTES,
            seq = 10L,
            kdfParams = fastKdf
        )
        LegacyEnvelopeDecoder.decode(v3Json, notesKey, SyncNamespace.SECURE_NOTES).use { decoded ->
            assertEquals(LegacyEnvelopeDecoder.SourceFormat.ENVELOPE_V3, decoded.sourceFormat)
            assertEquals(10L, decoded.seq)
            assertEquals("""{"ok":true}""", String(decoded.plainJsonBytes, Charsets.UTF_8))
        }
    }

    @Test
    fun envelopeDepthCountsOnlyUnquotedDelimiters() {
        val quoted = JSONObject().put("body", "[{\\\"".repeat(40)).toString()
        assertEquals(quoted, ZeroTrustEnvelopeV3.extractJsonSubstring(quoted))
        for (depth in listOf(32, 33)) {
            val data = "{\"data\":" + "[".repeat(depth) + "]".repeat(depth) + "}"
            assertThrows(IllegalArgumentException::class.java) { ZeroTrustEnvelopeV3.extractJsonSubstring(data) }
        }
        assertThrows(IllegalArgumentException::class.java) { ZeroTrustEnvelopeV3.extractJsonSubstring("{\"test\":[}") }
    }
}
