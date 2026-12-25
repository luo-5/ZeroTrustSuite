package net.zerotrust.authenticator.nfc

import net.zerotrust.authenticator.OtpType
import net.zerotrust.authenticator.TotpAccount
import net.zerotrust.crypto.AeadCipher
import net.zerotrust.crypto.Argon2Kdf
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.util.zip.CRC32

class NfcCompactVaultV2Test {

    @Test
    fun v2PreservesExactUpdatedAtTimestamp_andRejectsHeaderTampering() {
        val accounts = listOf(
            TotpAccount(
                issuer = "阿里云",
                name = "ops@example.com",
                secretKey = "JBSWY3DPEHPK3PXP",
                isPinned = true,
                updatedAt = 1761234567890L
            ),
            TotpAccount(
                issuer = "VPN",
                name = "hw-key",
                secretKey = "KRSXG5CTMVRXEZLU",
                otpType = OtpType.HOTP,
                counter = 77L,
                digits = 8,
                algorithm = "HmacSHA512",
                updatedAt = 1762222333444L
            )
        )
        val pass = "NfcV2StrongPass!".toCharArray()
        val cards = NfcCompactVaultCodec.encodeEncryptedVaultCards(
            accounts = accounts,
            passphraseChars = pass,
            maxPayloadPerCard = 95,
            argon2Iterations = 1,
            argon2MemoryKb = 1024,
            argon2Parallelism = 1
        )
        assertTrue(cards.size >= 2)
        cards.forEach { assertEquals(NfcCompactVaultCodec.FRAME_VERSION_V2, it.frameVersion) }

        val shards = cards.reversed().map {
            NfcCompactVaultCodec.parseVaultShardFrame(it.payloadBytes).getOrThrow()
        }
        val decoded = NfcCompactVaultCodec.decodeEncryptedVaultCards(
            shards = shards,
            passphraseChars = pass,
            argon2Iterations = 1,
            argon2MemoryKb = 1024,
            argon2Parallelism = 1
        ).getOrThrow()

        assertEquals(2, decoded.size)
        assertEquals(1761234567890L, decoded[0].updatedAt)
        assertEquals(1762222333444L, decoded[1].updatedAt)
        assertEquals(77L, decoded[1].counter)

        // Tampering setId on all shards + recomputing CRC32 must fail V2 AEAD AAD check
        val tampered = cards.map { card ->
            val raw = card.payloadBytes.copyOf()
            raw[4] = (raw[4].toInt() xor 0xFF).toByte()
            val bodyLen = raw.size - 4
            val crc = CRC32().apply { update(raw, 0, bodyLen) }.value.toInt()
            ByteBuffer.wrap(raw, bodyLen, 4).putInt(crc)
            NfcCompactVaultCodec.parseVaultShardFrame(raw).getOrThrow()
        }
        val tamperedResult = NfcCompactVaultCodec.decodeEncryptedVaultCards(
            shards = tampered,
            passphraseChars = pass,
            argon2Iterations = 1,
            argon2MemoryKb = 1024,
            argon2Parallelism = 1
        )
        assertTrue(tamperedResult.isFailure)
    }

    @Test
    fun truncateUtf8BytesSafely_neverSplitsMultiByteChineseOrSurrogateCodePoints() {
        // 100 Chinese characters = 300 UTF-8 bytes; limit 255 must yield 85 chars = 255 bytes cleanly
        val cjk100 = "中".repeat(100)
        val clippedCjk = NfcCompactVaultCodec.truncateUtf8BytesSafely(cjk100, 255)
        assertEquals(255, clippedCjk.size)
        val decodedCjk = String(clippedCjk, Charsets.UTF_8)
        assertFalse(decodedCjk.contains('\uFFFD'))
        assertEquals("中".repeat(85), decodedCjk)

        // 253 ASCII bytes + 1 4-byte supplementary surrogate char -> must stay at 253 bytes instead of splitting 4-byte sequence
        val supplementary = "\uD83D\uDD10" // U+1F510 (4 UTF-8 bytes)
        val mixed = "a".repeat(253) + supplementary
        val clippedMixed = NfcCompactVaultCodec.truncateUtf8BytesSafely(mixed, 255)
        assertEquals(253, clippedMixed.size)
        val decodedMixed = String(clippedMixed, Charsets.UTF_8)
        assertFalse(decodedMixed.contains('\uFFFD'))
        assertEquals("a".repeat(253), decodedMixed)
    }

    @Test
    fun v1LegacyZtVFrame_remainsReadableUnderV2Decoder() {
        val accounts = listOf(
            TotpAccount(issuer = "LegacyV1", name = "user@v1", secretKey = "JBSWY3DPEHPK3PXP")
        )
        val pass = "LegacyPass123".toCharArray()
        val rawV1 = NfcCompactCodecV1Legacy.serializeAccountsBinaryV1(accounts)
        val packed = NfcCompactCodecV1Legacy.packWithOptimalCompression(rawV1)
        val salt = Argon2Kdf.generateSalt()
        val dk = Argon2Kdf.deriveKey(pass, salt, iterations = 1, memoryKb = 1024, parallelism = 1)
        val aeadV1 = dk.use { AeadCipher.encrypt(packed, it, NfcCompactCodecV1Legacy.VAULT_AAD_V1) }
        val blob = salt + aeadV1

        val setId = 0x12345678
        val withoutCrc = ByteBuffer.allocate(10 + blob.size).apply {
            put(0x5A.toByte())
            put(0x56.toByte())
            put(NfcCompactVaultCodec.FRAME_VERSION_V1)
            put(0x00.toByte())
            putInt(setId)
            put(1.toByte())
            put(1.toByte())
            put(blob)
        }.array()
        val crc = NfcCompactCodecV1Legacy.computeCrc32(withoutCrc)
        val fullV1Frame = ByteBuffer.allocate(withoutCrc.size + 4).apply {
            put(withoutCrc)
            putInt(crc)
        }.array()

        val shard = NfcCompactVaultCodec.parseVaultShardFrame(fullV1Frame).getOrThrow()
        assertEquals(NfcCompactVaultCodec.FRAME_VERSION_V1, shard.frameVersion)
        val restored = NfcCompactVaultCodec.decodeEncryptedVaultCards(
            shards = listOf(shard),
            passphraseChars = pass,
            argon2Iterations = 1,
            argon2MemoryKb = 1024,
            argon2Parallelism = 1
        ).getOrThrow()
        assertEquals(1, restored.size)
        assertEquals("LegacyV1", restored[0].issuer)
        assertEquals("user@v1", restored[0].name)
    }
}
