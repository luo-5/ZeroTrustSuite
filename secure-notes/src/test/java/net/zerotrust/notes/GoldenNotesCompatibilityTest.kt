package net.zerotrust.notes

import net.zerotrust.crypto.Argon2Kdf
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Wave 0 Golden Compatibility Test Suite for :secure-notes.
 * Freezes SecureNote legacy JSON decoding and Notes V1 SyncPacket unarmored JSONArray
 * and PEM-armored {notes, deleted_ids} wire formats.
 */
class GoldenNotesCompatibilityTest {

    // --- 1. Legacy SecureNote.fromJson decoding ---

    @Test
    fun secureNote_fromJson_decodesMinimalLegacyJsonMissingModernFields() {
        val legacyJson = JSONObject(
            """
            {
              "id": "legacy-note-01",
              "title": "Legacy Server Key",
              "content": "ssh-ed25519 AAAA... root@host",
              "updatedAt": 1700000000000
            }
            """.trimIndent()
        )

        val note = SecureNote.fromJson(legacyJson)
        assertEquals("legacy-note-01", note.id)
        assertEquals("Legacy Server Key", note.title)
        assertEquals("ssh-ed25519 AAAA... root@host", note.content)
        assertEquals("默认", note.category)
        assertEquals(1700000000000L, note.updatedAt)
        assertEquals(1700000000000L, note.createdAt)
        assertFalse(note.isPinned)
        assertFalse(note.isFavorite)
        assertTrue(note.tags.isEmpty())
        assertEquals("DEFAULT", note.colorKey)
        assertFalse(note.isChecklist)
        assertTrue(note.checklistItems.isEmpty())
        assertFalse(note.isArchived)
        assertFalse(note.isTrashed)
        assertFalse(note.isLocked)
        assertEquals(0L, note.trashedAt)

        // Legacy trashed note missing trashedAt falls back to updatedAt;
        // legacy isChecklist=true missing checklistItems parses markdown lines.
        val legacyTrashedChecklistJson = JSONObject(
            """
            {
              "id": "legacy-note-02",
              "title": "Legacy Checklist",
              "content": "- [x] Done item\n- [ ] Open item",
              "updatedAt": 1700000050000,
              "isChecklist": true,
              "isTrashed": true
            }
            """.trimIndent()
        )
        val checklistNote = SecureNote.fromJson(legacyTrashedChecklistJson)
        assertTrue(checklistNote.isChecklist)
        assertTrue(checklistNote.isTrashed)
        assertEquals(1700000050000L, checklistNote.trashedAt)
        assertEquals(2, checklistNote.checklistItems.size)
        assertEquals("Done item", checklistNote.checklistItems[0].text)
        assertTrue(checklistNote.checklistItems[0].isChecked)
        assertEquals("Open item", checklistNote.checklistItems[1].text)
        assertFalse(checklistNote.checklistItems[1].isChecked)
    }

    // --- 2(a). Deterministic Notes V1 unarmored SyncPacket with inner JSONArray ---

    @Test
    fun syncManager_v1UnarmoredSyncPacket_innerJsonArray_decodesLosslessly() {
        val keyChars = "ZT-ABCD-EFGH-2345-6789-WXYZ".toCharArray()
        val fixedSaltB64 = "UVJTVFVWV1hZWltcXV5fYA=="
        val fixedCipherB64 =
            "AWFiY2RlZmdoaWprbOJOu2dYibYMpaYuhilS2Dkm//Q8djSjVnARvCCOadYGfFgs+uQcG34dUhGiFv1z06Dvc1aqOYbGbywXxr4upOkfVldt2P+cp0r6Mi13QIPd28zlqS13ZAYUfWluzZtpe3NM7rmL1H7Pw8kjWFuYtINlxfklQ9HnhQ9WQGjpWl9zvCCrTK+dMzwtfcly+jDVuNVffIDHhZrLx3cjBEsEHlySIOagXtf9HLmQ6P0E4Td/IsJQMkgj4cZPRptqEdw4zRZpkxbbF3H3"
        val expectedPayloadB64 =
            "eyJzYWx0IjoiVVZKVFZGVldWMWhaV2x0Y1hWNWZZQT09IiwiY2lwaGVyIjoiQVdGaVkyUmxabWRvYVdwcmJPSk91MmRZaWJZTXBhWXVoaWxTMkRrbS8vUThkalNqVm5BUnZDQ09hZFlHZkZncyt1UWNHMzRkVWhHaUZ2MXowNkR2YzFhcU9ZYkdieXdYeHI0dXBPa2ZWbGR0MlArY3AwcjZNaTEzUUlQZDI4emxxUzEzWkFZVWZXbHV6WnRwZTNOTTdybUwxSDdQdzhraldGdVl0SU5seGZrbFE5SG5oUTlXUUdqcFdsOXp2Q0NyVEsrZE16d3RmY2x5K2pEVnVOVmZmSURIaFpyTHgzY2pCRXNFSGx5U0lPYWdYdGY5SExtUTZQMEU0VGQvSXNKUU1rZ2o0Y1pQUnB0cUVkdzR6Ulpwa3hiYkYzSDMifQ=="
        val expectedChecksum = "e9d3988586bd05b8b3c0919ad270c5242f8bfc64e370c2383ed17fe8dc96780b"

        val fixedSalt = Base64.getDecoder().decode(fixedSaltB64)
        val fixedIv = ByteArray(12) { (0x61 + it).toByte() }
        val innerPlainJson =
            """[{"id":"note-v1-a","title":"Legacy Array Note","content":"Secret content A","category":"默认","updatedAt":1700000100000,"createdAt":1700000000000,"isPinned":true,"isFavorite":false}]"""

        // Verify deterministic Argon2Kdf + JCA AES/GCM/NoPadding 0x01 envelope matches frozen vector
        val derived = Argon2Kdf.deriveKey(keyChars, fixedSalt)
        val jcaCipherB64 = derived.use { dek ->
            dek.useBytes { raw ->
                encryptAeadV1WithFixedIv(innerPlainJson.toByteArray(Charsets.UTF_8), raw, fixedIv)
            }
        }
        assertEquals(fixedCipherB64, jcaCipherB64)

        val containerJson = """{"salt":"$fixedSaltB64","cipher":"$jcaCipherB64"}"""
        val constructedPayloadB64 = Base64.getEncoder().encodeToString(containerJson.toByteArray(Charsets.UTF_8))
        val constructedChecksum = sha256Hex(constructedPayloadB64.toByteArray(Charsets.UTF_8))
        assertEquals(expectedPayloadB64, constructedPayloadB64)
        assertEquals(expectedChecksum, constructedChecksum)

        val unarmoredJson = JSONObject().apply {
            put("version", 1)
            put("deviceId", "Golden-Device-V1")
            put("timestamp", 1700000100000L)
            put("payload", expectedPayloadB64)
            put("checksum", expectedChecksum)
        }.toString()

        val packet = SyncPacket(
            version = 1,
            deviceId = "Golden-Device-V1",
            timestamp = 1700000100000L,
            payloadBase64 = expectedPayloadB64,
            checksumSha256 = expectedChecksum
        )

        val fromPacket = SyncManager.unpackSyncPacketWithMetadata(packet, keyChars)
        val fromUnarmoredJson = SyncManager.importArmoredBackupWithMetadata(unarmoredJson, keyChars)

        for (unpacked in listOf(fromPacket, fromUnarmoredJson)) {
            assertTrue(unpacked.deletedIds.isEmpty())
            assertEquals(1, unpacked.notes.size)
            val note = unpacked.notes[0]
            assertEquals("note-v1-a", note.id)
            assertEquals("Legacy Array Note", note.title)
            assertEquals("Secret content A", note.content)
            assertEquals("默认", note.category)
            assertEquals(1700000100000L, note.updatedAt)
            assertEquals(1700000000000L, note.createdAt)
            assertTrue(note.isPinned)
            assertFalse(note.isFavorite)
            assertFalse(note.isLocked)
            assertTrue(note.tags.isEmpty())
        }

        // Tampered checksum must fail with SecurityException
        assertThrows(SecurityException::class.java) {
            SyncManager.unpackSyncPacketWithMetadata(
                packet.copy(checksumSha256 = "0".repeat(64)),
                keyChars
            )
        }
    }

    // --- 2(b). Deterministic Notes V1 PEM-armored packet with inner {notes, deleted_ids} ---

    @Test
    fun syncManager_v1PemArmoredPacket_innerNotesAndDeletedIds_decodesLosslessly() {
        val keyChars = "ZT-ABCD-EFGH-2345-6789-WXYZ".toCharArray()
        val fixedSaltB64 = "cXJzdHV2d3h5ent8fX5/gA=="
        val fixedCipherB64 =
            "AYGCg4SFhoeIiYqLjIZNFASAmUaqLwtQzEhfQjVpDhPblB0l7CeSZF29klBZ5hDvs0qapLfQAH93PMqzFmFcfYRUHDXI2YqMqx3lrff2Zfp3tpumZEf5NNUxtsRG5Nyy+9e6OSgD8tXnNohRXcUB1vshbJmxV188QulplE27uvTj0dOmiLlHCwo0Dh+7R0O0OhlxGqwCByQMkD9jivBaD9m6WKe1Ilzrhtma4vijTMtw64ARnZ93onfQRiUQSEqjCsQPpwi8NEg1sufA8A9kVHZo9oodLFYeyFLp2R/+tJMfPRn17gJQy+37ihhxHnkIfYjtWTWF0Wulcb9GeCgdohAffHlMwPIusYnUIPvVHS1AlNndxojbFHJqdr0oTnWkjMvecKGJktdpRkNp/AueCWW70nuhloYwdHMLrH0l1xMIjCIaAnYfa8NCOhNNKlXCkUCa5n5juJk0hZjWpXhiyDAi1cjB05U0R2a8ZZIvpz0vnVOWsGk5RkxwKbhBdp6OlaFWh1m5rgtnOdPl9juvnrXhrPN8/LdVP6WlJQmjfHdcBwPxHxNcGKwFPAcvit2A5zvblcQOv8IzheXlD5S8r0TsWAVy13tDnCf7hY/bmChUmZYXx6DVayeRDxsOk+V2B+gFXgyPuekGFpQ65/jXbL6eaZgT8en/PHrS1+Fnces+Rg9WGEgYx6Uye09GsXRlJ4r/rZPKezo5"
        val expectedPayloadB64 =
            "eyJzYWx0IjoiY1hKemRIVjJkM2g1ZW50OGZYNS9nQT09IiwiY2lwaGVyIjoiQVlHQ2c0U0Zob2VJaVlxTGpJWk5GQVNBbVVhcUx3dFF6RWhmUWpWcERoUGJsQjBsN0NlU1pGMjlrbEJaNWhEdnMwcWFwTGZRQUg5M1BNcXpGbUZjZllSVUhEWEkyWXFNcXgzbHJmZjJaZnAzdHB1bVpFZjVOTlV4dHNSRzVOeXkrOWU2T1NnRDh0WG5Ob2hSWGNVQjF2c2hiSm14VjE4OFF1bHBsRTI3dXZUajBkT21pTGxIQ3dvMERoKzdSME8wT2hseEdxd0NCeVFNa0Q5aml2QmFEOW02V0tlMUlsenJodG1hNHZpalRNdHc2NEFSblo5M29uZlFSaVVRU0VxakNzUVBwd2k4TkVnMXN1ZkE4QTlrVkhabzlvb2RMRllleUZMcDJSLyt0Sk1mUFJuMTdnSlF5KzM3aWhoeEhua0lmWWp0V1RXRjBXdWxjYjlHZUNnZG9oQWZmSGxNd1BJdXNZblVJUHZWSFMxQWxObmR4b2piRkhKcWRyMG9Ubldrak12ZWNLR0prdGRwUmtOcC9BdWVDV1c3MG51aGxvWXdkSE1MckgwbDF4TUlqQ0lhQW5ZZmE4TkNPaE5OS2xYQ2tVQ2E1bjVqdUprMGhaaldwWGhpeURBaTFjakIwNVUwUjJhOFpaSXZwejB2blZPV3NHazVSa3h3S2JoQmRwNk9sYUZXaDFtNXJndG5PZFBsOWp1dm5yWGhyUE44L0xkVlA2V2xKUW1qZkhkY0J3UHhIeE5jR0t3RlBBY3ZpdDJBNXp2YmxjUU92OEl6aGVYbEQ1UzhyMFRzV0FWeTEzdERuQ2Y3aFkvYm1DaFVtWllYeDZEVmF5ZVJEeHNPaytWMkIrZ0ZYZ3lQdWVrR0ZwUTY1L2pYYkw2ZWFaZ1Q4ZW4vUEhyUzErRm5jZXMrUmc5V0dFZ1l4NlV5ZTA5R3NYUmxKNHIvclpQS2V6bzUifQ=="
        val expectedChecksum = "397eb44fd47285069f3aefe752c58ca2d9c9af8bc107e3e067c03c66969e98ed"

        val fixedSalt = Base64.getDecoder().decode(fixedSaltB64)
        val fixedIv = ByteArray(12) { (0x81 + it).toByte() }
        val innerPlainJson =
            """{"notes":[{"id":"note-v1-b","title":"Checklist Vault","content":"- [x] Verify Wave 0\n- [ ] Refactor","category":"安全","updatedAt":1700000200000,"createdAt":1700000150000,"isPinned":false,"isFavorite":true,"colorKey":"MINT","isChecklist":true,"isArchived":false,"isTrashed":false,"isLocked":true,"trashedAt":0,"tags":["Wave0","Crypto"],"checklistItems":[{"id":"chk-1","text":"Verify Wave 0","isChecked":true},{"id":"chk-2","text":"Refactor","isChecked":false}]}],"deleted_ids":["del-note-1","del-note-2"]}"""

        val derived = Argon2Kdf.deriveKey(keyChars, fixedSalt)
        val jcaCipherB64 = derived.use { dek ->
            dek.useBytes { raw ->
                encryptAeadV1WithFixedIv(innerPlainJson.toByteArray(Charsets.UTF_8), raw, fixedIv)
            }
        }
        assertEquals(fixedCipherB64, jcaCipherB64)

        val containerJson = """{"salt":"$fixedSaltB64","cipher":"$jcaCipherB64"}"""
        val constructedPayloadB64 = Base64.getEncoder().encodeToString(containerJson.toByteArray(Charsets.UTF_8))
        val constructedChecksum = sha256Hex(constructedPayloadB64.toByteArray(Charsets.UTF_8))
        assertEquals(expectedPayloadB64, constructedPayloadB64)
        assertEquals(expectedChecksum, constructedChecksum)

        val packetJson = JSONObject().apply {
            put("version", 1)
            put("deviceId", "Golden-Device-V1")
            put("timestamp", 1700000200000L)
            put("payload", expectedPayloadB64)
            put("checksum", expectedChecksum)
        }.toString(2)

        val pemArmoredBackup = buildString {
            appendLine("-----BEGIN ZEROTRUST ENCRYPTED BACKUP-----")
            appendLine("Version: 1.0")
            appendLine("Device: Golden-Device-V1")
            appendLine("Timestamp: 1700000200000")
            appendLine("Checksum: $expectedChecksum")
            appendLine()
            appendLine(packetJson)
            appendLine("-----END ZEROTRUST ENCRYPTED BACKUP-----")
        }

        val pemArmoredNotesVault = buildString {
            appendLine("-----BEGIN ZEROTRUST ENCRYPTED NOTES VAULT-----")
            appendLine("Version: 1.0")
            appendLine("Device: Golden-Device-V1")
            appendLine("Timestamp: 1700000200000")
            appendLine("Checksum: $expectedChecksum")
            appendLine()
            appendLine(packetJson)
            appendLine("-----END ZEROTRUST ENCRYPTED NOTES VAULT-----")
        }

        val packet = SyncPacket(
            version = 1,
            deviceId = "Golden-Device-V1",
            timestamp = 1700000200000L,
            payloadBase64 = expectedPayloadB64,
            checksumSha256 = expectedChecksum
        )

        for (
            unpacked in listOf(
                SyncManager.importArmoredBackupWithMetadata(pemArmoredBackup, keyChars),
                SyncManager.importArmoredBackupWithMetadata(pemArmoredNotesVault, keyChars),
                SyncManager.unpackSyncPacketWithMetadata(packet, keyChars)
            )
        ) {
            assertEquals(setOf("del-note-1", "del-note-2"), unpacked.deletedIds)
            assertEquals(1, unpacked.notes.size)
            val note = unpacked.notes[0]
            assertEquals("note-v1-b", note.id)
            assertEquals("Checklist Vault", note.title)
            assertEquals("安全", note.category)
            assertEquals("MINT", note.colorKey)
            assertFalse(note.isPinned)
            assertTrue(note.isFavorite)
            assertTrue(note.isChecklist)
            assertFalse(note.isArchived)
            assertFalse(note.isTrashed)
            assertTrue(note.isLocked)
            assertEquals(0L, note.trashedAt)
            assertEquals(listOf("Wave0", "Crypto"), note.tags)
            assertEquals(2, note.checklistItems.size)
            assertEquals("chk-1", note.checklistItems[0].id)
            assertEquals("Verify Wave 0", note.checklistItems[0].text)
            assertTrue(note.checklistItems[0].isChecked)
            assertEquals("chk-2", note.checklistItems[1].id)
            assertEquals("Refactor", note.checklistItems[1].text)
            assertFalse(note.checklistItems[1].isChecked)
        }

        // Wrong sync key must fail AEAD authentication
        assertThrows(SecurityException::class.java) {
            SyncManager.importArmoredBackupWithMetadata(pemArmoredBackup, "WRONG-KEY-123456".toCharArray())
        }
    }

    private fun encryptAeadV1WithFixedIv(plaintext: ByteArray, keyBytes: ByteArray, ivBytes: ByteArray): String {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(128, ivBytes))
        val ct = cipher.doFinal(plaintext)
        val payload = ByteBuffer.allocate(1 + ivBytes.size + ct.size).apply {
            put(0x01.toByte())
            put(ivBytes)
            put(ct)
        }.array()
        return Base64.getEncoder().encodeToString(payload)
    }

    private fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }
}
