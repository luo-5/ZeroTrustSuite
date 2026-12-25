package net.zerotrust.authenticator

import net.zerotrust.sync.LegacyEnvelopeDecoder
import net.zerotrust.sync.SyncNamespace
import net.zerotrust.sync.ZeroTrustEnvelopeV3
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class EnvelopeV3BackupInteropTest {

    private val fastKdf = ZeroTrustEnvelopeV3.KdfParams(
        alg = ZeroTrustEnvelopeV3.KDF_ALG_ARGON2ID,
        memoryKb = 1024,
        iterations = 1,
        parallelism = 1
    )

    @Test
    fun exportV3JsonAndArmored_decryptsWithTombstones_andRejectsAadTamperOrCrossNamespace() {
        val accounts = listOf(
            TotpAccount(
                id = "v3-1",
                name = "alice@corp.io",
                issuer = "GitLab",
                secretKey = "JBSWY3DPEHPK3PXP",
                isPinned = true,
                updatedAt = 1760000111000L
            ),
            TotpAccount(
                id = "v3-2",
                name = "vpn-token",
                issuer = "CorpVPN",
                secretKey = "KRSXG5CTMVRXEZLU",
                otpType = OtpType.HOTP,
                counter = 9L,
                digits = 8,
                algorithm = "HmacSHA256"
            )
        )
        val tombstones = setOf(accounts[0].tombstoneIdHash())
        val key = "ZT-V3-INTEROP-TEST-KEY-2026".toCharArray()

        val v3Json = EncryptedBackupManager.exportEncryptedBackup(
            accounts = accounts,
            backupPassword = key,
            deletedTombstones = tombstones,
            seq = 4L,
            deviceId = "Pixel-Test",
            kdfParams = fastKdf,
            armored = false
        )
        assertTrue(ZeroTrustEnvelopeV3.isV3Envelope(v3Json))
        val meta = ZeroTrustEnvelopeV3.extractPlainMetadata(v3Json)
        assertEquals(SyncNamespace.AUTHENTICATOR, meta.namespace)
        assertEquals(4L, meta.seq)

        val unpacked = EncryptedBackupManager.decryptFromJson(v3Json, key)
        assertEquals(2, unpacked.accounts.size)
        assertEquals(tombstones, unpacked.deletedTombstones)
        assertEquals(9L, unpacked.accounts[1].counter)

        // PEM armored V3 roundtrip
        val armored = EncryptedBackupManager.exportEncryptedBackup(
            accounts = accounts,
            backupPassword = key,
            deletedTombstones = tombstones,
            seq = 5L,
            kdfParams = fastKdf,
            armored = true
        )
        assertTrue(armored.contains(ZeroTrustEnvelopeV3.ARMOR_HEADER))
        val unpackedArmored = EncryptedBackupManager.decryptFromJson(armored, key)
        assertEquals(2, unpackedArmored.accounts.size)

        // Tampering outer seq or namespace must fail AEAD verification
        val tamperedSeq = JSONObject(v3Json).put("seq", 99L).toString()
        assertThrows(SecurityException::class.java) {
            EncryptedBackupManager.decryptFromJson(tamperedSeq, key)
        }

        // Cross-namespace packet (SECURE_NOTES) must be rejected when decoded as AUTHENTICATOR
        val notesPacket = ZeroTrustEnvelopeV3.seal(
            plainBytes = """{"notes":[]}""".toByteArray(Charsets.UTF_8),
            syncKeyChars = key,
            namespace = SyncNamespace.SECURE_NOTES,
            kdfParams = fastKdf
        )
        assertThrows(SecurityException::class.java) {
            EncryptedBackupManager.decryptFromJson(notesPacket, key)
        }
        assertThrows(SecurityException::class.java) {
            LegacyEnvelopeDecoder.decode(v3Json, key, SyncNamespace.SECURE_NOTES)
        }
    }
}
