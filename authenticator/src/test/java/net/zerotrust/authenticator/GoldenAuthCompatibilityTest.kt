package net.zerotrust.authenticator

import net.zerotrust.authenticator.nfc.NfcCompactVaultCodec
import net.zerotrust.crypto.Argon2Kdf
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Wave 0 Golden Compatibility Test Suite for :authenticator.
 * Freezes TotpAccount tombstones & legacy JSON decoding, V1/V2 .ztbak encrypted backup wire formats,
 * and NfcCompactVaultCodec V1 binary serialization with TOTP/HOTP and CJK UTF-8 fields.
 */
class GoldenAuthCompatibilityTest {

    // --- 1. Known-answer tombstone hashes ---

    @Test
    fun totpAccount_tombstoneHashes_matchFrozenSha256V2DomainDigests() {
        val totpAccount = TotpAccount(
            id = "acc-golden-001",
            name = " Alice@Example.COM ",
            issuer = " GitHub ",
            secretKey = "jbsw y3dp ehpk 3pxp====",
            otpType = OtpType.TOTP
        )
        assertEquals(
            "github|alice@example.com|JBSWY3DPEHPK3PXP|TOTP",
            totpAccount.normalizedFingerprint()
        )
        assertEquals(
            "sha256:993205d91b196fecf44cf6b29168d00e4b56891e0512459e98ed77bad45e20ee",
            totpAccount.tombstoneFingerprintHash()
        )
        assertEquals(
            "sha256:cdf05159498c18517ba0509d5e38c9141c01d18b1b7498d4ee61bf102b88c7cb",
            totpAccount.tombstoneIdHash()
        )

        val hotpAccount = TotpAccount(
            id = "acc-golden-002",
            name = "ops@corp.local",
            issuer = "VPN",
            secretKey = "KRSXG5CTMVRXEZLU",
            otpType = OtpType.HOTP,
            counter = 42L
        )
        assertEquals(
            "sha256:c1e0ea43902f42d8caeb624907726be1576c8c169399bd9fdfa9d953538c861d",
            hotpAccount.tombstoneFingerprintHash()
        )
        assertEquals(
            "sha256:68f685139468b8a77837efd93d7cc2d1fe872ddbca2b58525c164f28c4e5ea3b",
            hotpAccount.tombstoneIdHash()
        )
    }

    // --- 2. Legacy pre-HOTP TotpAccount.fromJson ---

    @Test
    fun totpAccount_fromJson_decodesMinimalPreHotpJsonWithExpectedDefaults() {
        val preHotpJson = JSONObject(
            """
            {
              "id": "legacy-pre-hotp-01",
              "name": "alice@example.com",
              "issuer": "GitHub",
              "secretKey": "JBSWY3DPEHPK3PXP",
              "digits": 6,
              "period": 30,
              "algorithm": "HmacSHA1"
            }
            """.trimIndent()
        )

        val decoded = TotpAccount.fromJson(preHotpJson)
        assertEquals("legacy-pre-hotp-01", decoded.id)
        assertEquals("alice@example.com", decoded.name)
        assertEquals("GitHub", decoded.issuer)
        assertEquals("JBSWY3DPEHPK3PXP", decoded.secretKey)
        assertEquals(6, decoded.digits)
        assertEquals(30, decoded.period)
        assertEquals("HmacSHA1", decoded.algorithm)
        assertEquals(OtpType.TOTP, decoded.otpType)
        assertEquals(0L, decoded.counter)
        assertFalse(decoded.isPinned)
        assertTrue(decoded.updatedAt > 0L)

        // Even sparser legacy JSON missing optional fields
        val ultraMinimalJson = JSONObject(
            """
            {
              "name": "bob",
              "secretKey": "KRSXG5CTMVRXEZLU"
            }
            """.trimIndent()
        )
        val minimal = TotpAccount.fromJson(ultraMinimalJson)
        assertEquals("bob", minimal.name)
        assertEquals("", minimal.issuer)
        assertEquals("KRSXG5CTMVRXEZLU", minimal.secretKey)
        assertEquals(6, minimal.digits)
        assertEquals(30, minimal.period)
        assertEquals("HmacSHA1", minimal.algorithm)
        assertEquals(OtpType.TOTP, minimal.otpType)
        assertEquals(0L, minimal.counter)
        assertFalse(minimal.isPinned)
    }

    // --- 3. Deterministic V1 & V2 .ztbak encrypted backup packets ---

    @Test
    fun encryptedBackupManager_v1ZtbakPacket_decryptsOuterTombstonesAndInnerJsonArray() {
        val password = "GoldenBackupPass!2026"
        val fixedSaltB64 = "ERITFBUWFxgZGhscHR4fIA=="
        val fixedCipherB64 =
            "ASEiIyQlJicoKSorLJydzgFPc76W74hSsxj2uhoBcmPnacATlOCPrJcaSYxQaWZJP2NvlZ9dRs+0ebZXwUaHew3oNdh5HMLF+0exvF8nUIL3vKkDMQLIsrOi1LH8WCIbsQy9+C5XK4jpgDjUPwWDB4k7HtJsdoQkMjILVm3HqWwtCAC7doJjSFSGrlA7RLgmhZrA2lzpmnD1+Kdhgma+5Z9/4gZpbdKGwpA="

        val fixedSalt = Base64.getDecoder().decode(fixedSaltB64)
        val fixedIv = ByteArray(12) { (0x21 + it).toByte() }
        val innerPlainJson =
            """[{"id":"v1-acc-1","name":"alice@example.com","issuer":"GitHub","secretKey":"JBSWY3DPEHPK3PXP","digits":6,"period":30,"algorithm":"HmacSHA1"}]"""

        // Verify Argon2Kdf (m=65536, t=3, p=4) + JCA AES/GCM/NoPadding reproduces exact V1 ciphertext
        val derived = Argon2Kdf.deriveKey(password.toCharArray(), fixedSalt, iterations = 3, memoryKb = 65536, parallelism = 4)
        val jcaCipherB64 = derived.use { dek ->
            dek.useBytes { raw ->
                encryptAeadV1WithFixedIv(innerPlainJson.toByteArray(Charsets.UTF_8), raw, fixedIv)
            }
        }
        assertEquals(fixedCipherB64, jcaCipherB64)

        val v1BackupJson = JSONObject().apply {
            put("magic", "ZT_AUTH_ENCRYPTED_BACKUP_V1")
            put("version", 1)
            put("salt", fixedSaltB64)
            put("ciphertext", fixedCipherB64)
            put("deletedTombstones", JSONArray().put("sha256:deadbeef"))
        }.toString()

        val restored = EncryptedBackupManager.importEncryptedBackupWithMetadata(v1BackupJson, password.toCharArray())
        assertEquals(setOf("sha256:deadbeef"), restored.deletedTombstones)
        assertEquals(1, restored.accounts.size)

        val acc = restored.accounts[0]
        assertEquals("v1-acc-1", acc.id)
        assertEquals("alice@example.com", acc.name)
        assertEquals("GitHub", acc.issuer)
        assertEquals("JBSWY3DPEHPK3PXP", acc.secretKey)
        assertEquals(6, acc.digits)
        assertEquals(30, acc.period)
        assertEquals("HmacSHA1", acc.algorithm)
        assertEquals(OtpType.TOTP, acc.otpType)
        assertEquals(0L, acc.counter)
        assertFalse(acc.isPinned)
    }

    @Test
    fun encryptedBackupManager_v2ZtbakPacket_decryptsInnerEnvelopeWithHotpCounter42() {
        val password = "GoldenBackupPass!2026"
        val fixedSaltB64 = "MTIzNDU2Nzg5Ojs8PT4/QA=="
        val fixedCipherB64 =
            "AUFCQ0RFRkdISUpLTBdTT+PN0OqWh1gjxfrblk+yzOM7DcmCw6SpcGE0WBS61L8JSw23V4K+tz2yCtzJq8BV7SjisvuQZfsKGJIaPBRESU21hwDCHegH/3Aa9pAqTLPA4ludybX+cE3ZQQSejaV1gu6SHHr9AiRHGpGg3ztAnper+0Ed5ZACsuUljBhXerpk8pKkvox1kxEwB4sEppbVpsK0rJwguKy0Ol862jPbCjcMpAdr7UGKbvuDiQuWniYUc9qZ1zvTdyV/WuJoCBNW8TM10wMk73gXu9e4B/56TiBWP/e13k55roAfVppRO+cJQBorcGLRs/EVb90B0NwXoEPw6nM3Mw+EafkhmeV8hwHnXVlm11wC1s5BLONDcYjwjcwnPy3BEgZ/sGFVfbTuPNMj6zxnWJwL+B+1xXwxu9W8mSNkP0W5uvrR27Wfm5/KU4+9R+azjzKo0KNl3kq8uw1uU4Ixrh5VVc7GvIr+fZI4i0yiH02WPG9ZpfougmpdoylBBlYoDRDbBajaTbYZT4THi0GjF0vM+gopBDJ8Lv1anblt1I8cShXAQkT6PwBRO7p5G3mwz/FdjI3rk6bHhKIj82ZIIl0Da/Eu2ZyNrEicLUbKeBxUvQO1inwMuAg4f4/n7qcVhnv0foszzI5vazoQHhkFT/A5TI8gKtqhhPwrroFzoDVvuUGqEQ=="

        val fixedSalt = Base64.getDecoder().decode(fixedSaltB64)
        val fixedIv = ByteArray(12) { (0x41 + it).toByte() }
        val innerPlainJson =
            """{"accounts":[{"id":"v2-totp-1","name":"alice@example.com","issuer":"GitHub","secretKey":"JBSWY3DPEHPK3PXP","digits":6,"period":30,"algorithm":"HmacSHA1","otpType":"TOTP","counter":0,"isPinned":true,"updatedAt":1700000000000},{"id":"v2-hotp-2","name":"ops@corp.local","issuer":"VPN","secretKey":"KRSXG5CTMVRXEZLU","digits":8,"period":30,"algorithm":"HmacSHA256","otpType":"HOTP","counter":42,"isPinned":false,"updatedAt":1700000005000}],"deletedTombstones":["sha256:cafe0001","sha256:cafe0002"]}"""

        val derived = Argon2Kdf.deriveKey(password.toCharArray(), fixedSalt, iterations = 3, memoryKb = 65536, parallelism = 4)
        val jcaCipherB64 = derived.use { dek ->
            dek.useBytes { raw ->
                encryptAeadV1WithFixedIv(innerPlainJson.toByteArray(Charsets.UTF_8), raw, fixedIv)
            }
        }
        assertEquals(fixedCipherB64, jcaCipherB64)

        val v2BackupJson = JSONObject().apply {
            put("magic", "ZT_AUTH_ENCRYPTED_BACKUP_V1")
            put("version", 2)
            put("salt", fixedSaltB64)
            put("ciphertext", fixedCipherB64)
            put("timestamp", 1700000000000L)
        }.toString()

        val restored = EncryptedBackupManager.importEncryptedBackupWithMetadata(v2BackupJson, password.toCharArray())
        assertEquals(setOf("sha256:cafe0001", "sha256:cafe0002"), restored.deletedTombstones)
        assertEquals(2, restored.accounts.size)

        val first = restored.accounts[0]
        assertEquals("v2-totp-1", first.id)
        assertEquals("alice@example.com", first.name)
        assertEquals("GitHub", first.issuer)
        assertEquals("JBSWY3DPEHPK3PXP", first.secretKey)
        assertEquals(6, first.digits)
        assertEquals(30, first.period)
        assertEquals("HmacSHA1", first.algorithm)
        assertEquals(OtpType.TOTP, first.otpType)
        assertEquals(0L, first.counter)
        assertTrue(first.isPinned)
        assertEquals(1700000000000L, first.updatedAt)

        val second = restored.accounts[1]
        assertEquals("v2-hotp-2", second.id)
        assertEquals("ops@corp.local", second.name)
        assertEquals("VPN", second.issuer)
        assertEquals("KRSXG5CTMVRXEZLU", second.secretKey)
        assertEquals(8, second.digits)
        assertEquals(30, second.period)
        assertEquals("HmacSHA256", second.algorithm)
        assertEquals(OtpType.HOTP, second.otpType)
        assertEquals(42L, second.counter)
        assertFalse(second.isPinned)
        assertEquals(1700000005000L, second.updatedAt)

        // Wrong password must fail
        assertThrows(SecurityException::class.java) {
            EncryptedBackupManager.importEncryptedBackupWithMetadata(v2BackupJson, "WrongPassword!".toCharArray())
        }
    }

    // --- 4. NfcCompactVaultCodec V1 round-trip with mixed TOTP/HOTP + CJK ---

    @Test
    fun nfcCompactVaultCodec_v1_roundTripsMixedTotpHotpAndMultiByteCjkLosslessly() {
        val accounts = listOf(
            TotpAccount(
                name = "GitHub:测试",
                issuer = "阿里云控制台",
                secretKey = "JBSWY3DPEHPK3PXP",
                digits = 6,
                period = 30,
                algorithm = "HmacSHA1",
                otpType = OtpType.TOTP,
                counter = 0L,
                isPinned = true
            ),
            TotpAccount(
                name = "admin@aliyun.com",
                issuer = "阿里云控制台",
                secretKey = "KRSXG5CTMVRXEZLU",
                digits = 8,
                period = 60,
                algorithm = "HmacSHA256",
                otpType = OtpType.TOTP,
                counter = 0L,
                isPinned = false
            ),
            TotpAccount(
                name = "token-硬件#1",
                issuer = "GitHub:测试",
                secretKey = "MFRGGZDFMZTWQ2LK",
                digits = 7,
                period = 30,
                algorithm = "HmacSHA512",
                otpType = OtpType.HOTP,
                counter = 42L,
                isPinned = true
            )
        )
        val passphrase = "NfcVaultPass!2026".toCharArray()

        // Single-card round-trip (default NTAG216 capacity)
        val cards = NfcCompactVaultCodec.encodeEncryptedVaultCards(
            accounts = accounts,
            passphraseChars = passphrase
        )
        assertEquals(1, cards.size)
        assertTrue(cards[0].estimatedNdefBytes <= NfcCompactVaultCodec.NTAG216_MAX_NDEF_BYTES)

        val shards = cards.map { NfcCompactVaultCodec.parseVaultShardFrame(it.payloadBytes).getOrThrow() }
        val decoded = NfcCompactVaultCodec.decodeEncryptedVaultCards(
            shards = shards,
            passphraseChars = passphrase
        ).getOrThrow()

        assertAccountsEqualIgnoringTransientIds(accounts, decoded)

        // Multi-card sharded round-trip (force small card capacity and decode out-of-order)
        val shardedCards = NfcCompactVaultCodec.encodeEncryptedVaultCards(
            accounts = accounts,
            passphraseChars = passphrase,
            maxPayloadPerCard = 90,
            argon2Iterations = 1,
            argon2MemoryKb = 1024,
            argon2Parallelism = 1
        )
        assertTrue(shardedCards.size >= 2)
        val reversedShards = shardedCards.reversed().map {
            NfcCompactVaultCodec.parseVaultShardFrame(it.payloadBytes).getOrThrow()
        }
        val decodedFromShards = NfcCompactVaultCodec.decodeEncryptedVaultCards(
            shards = reversedShards,
            passphraseChars = passphrase,
            argon2Iterations = 1,
            argon2MemoryKb = 1024,
            argon2Parallelism = 1
        ).getOrThrow()

        assertAccountsEqualIgnoringTransientIds(accounts, decodedFromShards)

        // Corrupt CRC32 must fail shard parsing
        val corrupted = shardedCards[0].payloadBytes.copyOf()
        corrupted[10] = (corrupted[10].toInt() xor 0x01).toByte()
        assertTrue(NfcCompactVaultCodec.parseVaultShardFrame(corrupted).isFailure)
    }

    private fun assertAccountsEqualIgnoringTransientIds(expected: List<TotpAccount>, actual: List<TotpAccount>) {
        assertEquals(expected.size, actual.size)
        for (i in expected.indices) {
            val e = expected[i]
            val a = actual[i]
            assertEquals(e.issuer, a.issuer)
            assertEquals(e.name, a.name)
            assertEquals(e.secretKey, a.secretKey)
            assertEquals(e.digits, a.digits)
            assertEquals(e.period, a.period)
            assertEquals(e.algorithm, a.algorithm)
            assertEquals(e.otpType, a.otpType)
            assertEquals(e.counter, a.counter)
            assertEquals(e.isPinned, a.isPinned)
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
}
