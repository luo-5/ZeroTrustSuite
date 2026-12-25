package net.zerotrust.crypto

import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.Arrays
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Wave 0 Golden Compatibility Test Suite for :core-crypto.
 * Freezes binary frame layouts, AEAD v0x01 envelope, HMAC domain separation,
 * PIN hashing (V1 SHA-256 & V2 Argon2id), and NFC Shamir V1 Mode 0 / Mode 1 wire formats.
 */
class GoldenCryptoCompatibilityTest {

    // --- 1. KeystoreBlobStore V1 frame vectors ---

    @Test
    fun keystoreBlobStore_v1Frame_matchesExactBigEndianHeaderAndRejectsInvalidIvLengths() {
        val iv12 = ByteArray(12) { it.toByte() }
        val ciphertext = ByteArray(24) { (0xA0 + it).toByte() }
        val expectedHex =
            "0000000c" +
                "000102030405060708090a0b" +
                "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7"

        val packed = KeystoreBlobStore.packFrame(iv12, ciphertext)
        assertEquals(expectedHex, packed.toHex())

        val (unpackedIv, unpackedCipher) = KeystoreBlobStore.unpackFrame(expectedHex.hexToBytes())
        assertArrayEquals(iv12, unpackedIv)
        assertArrayEquals(ciphertext, unpackedCipher)

        // Upper boundary: 32-byte IV is valid
        val iv32 = ByteArray(32) { (0x20 + it).toByte() }
        val packed32 = KeystoreBlobStore.packFrame(iv32, ciphertext)
        val (unpackedIv32, unpackedCipher32) = KeystoreBlobStore.unpackFrame(packed32)
        assertArrayEquals(iv32, unpackedIv32)
        assertArrayEquals(ciphertext, unpackedCipher32)

        // Reject IV lengths < 12 and > 32 in packFrame
        assertThrows(IllegalArgumentException::class.java) { KeystoreBlobStore.packFrame(ByteArray(11), ciphertext) }
        assertThrows(IllegalArgumentException::class.java) { KeystoreBlobStore.packFrame(ByteArray(33), ciphertext) }

        // Reject IV lengths < 12 and > 32 in unpackFrame
        val invalidTooShortIvFrame = ByteBuffer.allocate(4 + 11 + 24).apply { putInt(11); put(ByteArray(11)); put(ciphertext) }.array()
        assertThrows(SecurityException::class.java) { KeystoreBlobStore.unpackFrame(invalidTooShortIvFrame) }

        val invalidTooLongIvFrame = ByteBuffer.allocate(4 + 33 + 24).apply { putInt(33); put(ByteArray(33)); put(ciphertext) }.array()
        assertThrows(SecurityException::class.java) { KeystoreBlobStore.unpackFrame(invalidTooLongIvFrame) }
    }

    // --- 2. AeadCipher V1 (0x01) deterministic JCA vector ---

    @Test
    fun aeadCipher_v1Envelope_matchesDeterministicJcaVectorAndDecryptsWithoutAad() {
        val keyBytes = ByteArray(32) { it.toByte() }
        val ivBytes = ByteArray(12) { (0x10 + it).toByte() }
        val plaintext = "ZeroTrustSuite-V1-Golden-Plaintext!".toByteArray(Charsets.UTF_8)

        val expectedB64 =
            "ARAREhMUFRYXGBkaGyeb6nkdu0/AviZ9dHscRAXmfQlhd6Yy38qpjgY3OiC+KJ12yKef8hMoM8XpEXfHT6OmnQ=="
        val expectedHex =
            "01101112131415161718191a1b279bea791dbb4fc0be267d747b1c4405e67d096177a632dfcaa98e06373a20be289d76c8a79ff2132833c5e91177c74fa3a69d"

        // Cross-verify JCA AES/GCM/NoPadding directly produces identical V1 bytes
        val jcaCipher = Cipher.getInstance("AES/GCM/NoPadding")
        jcaCipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(128, ivBytes))
        val jcaCipherBytes = jcaCipher.doFinal(plaintext)
        val constructedPayload = ByteBuffer.allocate(1 + ivBytes.size + jcaCipherBytes.size).apply {
            put(0x01.toByte())
            put(ivBytes)
            put(jcaCipherBytes)
        }.array()

        assertEquals(expectedB64, Base64.getEncoder().encodeToString(constructedPayload))
        assertEquals(expectedHex, constructedPayload.toHex())

        // Verify AeadCipher.decrypt decodes the hardcoded Base64 and Hex V1 vectors without AAD
        SecureBytes(keyBytes.copyOf()).use { key ->
            val decryptedFromB64 = AeadCipher.decrypt(Base64.getDecoder().decode(expectedB64), key)
            assertArrayEquals(plaintext, decryptedFromB64)

            val decryptedFromHex = AeadCipher.decrypt(expectedHex.hexToBytes(), key)
            assertArrayEquals(plaintext, decryptedFromHex)
        }

        // Unsupported version byte must fail
        val badVersion = expectedHex.hexToBytes().also { it[0] = 0x02 }
        SecureBytes(keyBytes.copyOf()).use { key ->
            assertThrows(SecurityException::class.java) { AeadCipher.decrypt(badVersion, key) }
        }
    }

    // --- 3. SyncKeyStore domain-separated HMAC-SHA256 vectors ---

    @Test
    fun syncKeyStore_deriveVaultIdAndAuthToken_matchFrozenHmacSha256Digests() {
        val randomFormatKey = "ZT-ABCD-EFGH-2345-6789-WXYZ".toCharArray()
        val legacy6CharKey = "123456".toCharArray()

        // High-entropy ZT- key across both namespaces
        assertEquals(
            "6cb16ee81f7a2e63aad492fbc3a6088b67e9fcf29ef146426f8318303c2fe10e",
            SyncKeyStore.deriveVaultId(randomFormatKey, "authenticator")
        )
        assertEquals(
            "09b0b15aa62bf5bfbf6188a37382fd2e912ad37a6d1a281468c5b481917cf88a",
            SyncKeyStore.deriveAuthToken(randomFormatKey, "authenticator")
        )
        assertEquals(
            "d9a0732c7285f5f21be5a165c6bb6aa5d2cf39f8e2281ee66491ac65a5018e08",
            SyncKeyStore.deriveVaultId(randomFormatKey, "secure-notes")
        )
        assertEquals(
            "47609b1d439c4bb449a6383cb2456b74251c0f481de30ffa91c158cec0f5ae07",
            SyncKeyStore.deriveAuthToken(randomFormatKey, "secure-notes")
        )

        // Legacy 6-char key across both namespaces
        assertEquals(
            "c464e9ea2e431fa6d3e80d5e3b8c0fa846e98a4b5c4566eaf2648429c4c418c7",
            SyncKeyStore.deriveVaultId(legacy6CharKey, "authenticator")
        )
        assertEquals(
            "3caccb5e24eae67f2ed7f8c932bbdc2234c7c33347b1ee7bb9d607c7a1b463d5",
            SyncKeyStore.deriveAuthToken(legacy6CharKey, "authenticator")
        )
        assertEquals(
            "271e089b21c275baaf3bb53af705d513bf4ba94fa29ef9071dff6746521ea870",
            SyncKeyStore.deriveVaultId(legacy6CharKey, "secure-notes")
        )
        assertEquals(
            "c2dab2557e091db10c685e6cd182af796eb35007774958e53e8565c2d1d5d91f",
            SyncKeyStore.deriveAuthToken(legacy6CharKey, "secure-notes")
        )
    }

    // --- 4. PinHasher legacy V1 & Argon2id V2 vectors ---

    @Test
    fun pinHasher_v1Sha256AndV2Argon2idVectors_verifyPin8888AndRejectWrongPin() {
        val pin = "8888"

        // Legacy V1: SHA-256("ZT_PIN_SALT_V1:" + pin) lowercase hex
        val expectedLegacyV1Hex = "cb59f38023eadb95698c69e7128f1f9f9c787120f523133b67a8f540343e0c48"
        val computedV1Hex = MessageDigest.getInstance("SHA-256")
            .digest(("ZT_PIN_SALT_V1:$pin").toByteArray(Charsets.UTF_8))
            .toHex()
        assertEquals(expectedLegacyV1Hex, computedV1Hex)
        assertFalse(PinHasher.isV2Hash(expectedLegacyV1Hex))
        assertFalse(PinHasher.verifyPinV2(pin.toCharArray(), expectedLegacyV1Hex))

        // V2: "v2$<saltB64>$<hashB64>" using Argon2id (m=16384, t=2, p=2, 32B)
        val fixedSalt = ByteArray(16) { (0x30 + it).toByte() }
        val expectedV2Vector = "v2\$MDEyMzQ1Njc4OTo7PD0+Pw==\$VtvDNovSFUxfX4tu2It1eRHaf5CZHtwf6i3Y23qYQK4="

        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withIterations(2)
            .withMemoryAsKB(16384)
            .withParallelism(2)
            .withSalt(fixedSalt)
            .build()
        val generator = Argon2BytesGenerator()
        generator.init(params)
        val outHash = ByteArray(32)
        val pinBytes = pin.toByteArray(Charsets.UTF_8)
        generator.generateBytes(pinBytes, outHash, 0, outHash.size)

        val constructedV2 = "v2\$" +
            Base64.getEncoder().encodeToString(fixedSalt) +
            "\$" +
            Base64.getEncoder().encodeToString(outHash)
        assertEquals(expectedV2Vector, constructedV2)

        assertTrue(PinHasher.isV2Hash(expectedV2Vector))
        assertTrue(PinHasher.verifyPinV2("8888".toCharArray(), expectedV2Vector))
        assertFalse(PinHasher.verifyPinV2("8889".toCharArray(), expectedV2Vector))
        assertFalse(PinHasher.verifyPinV2("0000".toCharArray(), expectedV2Vector))
    }

    // --- 5. NfcShamirCodec V1 Mode 0 & Mode 1 deterministic vectors ---

    @Test
    fun nfcShamirCodec_v1Mode0_authAndNotes_reconstruct2of3AndRejectCorruptOrWrongScope() {
        val expectedKey = "ZT-ABCD-EFGH-2345-6789-WXYZ"

        val authFramesHex = listOf(
            "5a530101112233440203015a6b67d7ca828193a1b72950607000745848b8a88389e7d9cb2e437d6f1dfe1d518431c0e18e",
            "5a53010111223344020302b4d6e35b7368dafb9cb9256f0a29d89fe6c537146a538ce1c62b7f1235d416a6df022e64e4ee",
            "5a53010111223344020303eebd9fd6edc71a2a7e4a217a2c1e90c68cbebb89c4ec5c0034286b3703934ecfa589895e03d5"
        )
        val notesFramesHex = listOf(
            "5a530102556677880203015a6b67d7ca828193a1b72950607000745848b8a88389e7d9cb2e437d6f1d19b0640964fbd45e",
            "5a53010255667788020302b4d6e35b7368dafb9cb9256f0a29d89fe6c537146a538ce1c62b7f1235d4f10bea8f7b5fd13e",
            "5a53010255667788020303eebd9fd6edc71a2a7e4a217a2c1e90c68cbebb89c4ec5c0034286b370393a9629004dc653605"
        )

        verifyMode0VectorSet(authFramesHex, NfcShamirCodec.AppScope.AUTH, NfcShamirCodec.AppScope.NOTES, 0x11223344, expectedKey)
        verifyMode0VectorSet(notesFramesHex, NfcShamirCodec.AppScope.NOTES, NfcShamirCodec.AppScope.AUTH, 0x55667788, expectedKey)
    }

    @Test
    fun nfcShamirCodec_v1Mode1_authAndNotes_reconstruct2of3AndRejectCorruptOrWrongScope() {
        val expectedKey = "ZT-ABCD-EFGH-2345-6789-WXYZ"
        val passphrase = "GoldenPass!2026"

        val authFramesHex = listOf(
            "5a530101aabbccdd020301a4f6869aaabe4e5a6a76062a3acedeeafac787b9ab594f796b190729dbc9c3204f91593e143c226eca6130772dc36d4334faf6955342b86b394e06532cb019dbe9bc197199a71932e65de806b9",
            "5a530101aabbccdd0203025037d4e98aab537e1d34d78aa953701d3e96e59abb47620d2ccbe6b943643de71bf06b2d0f125f2a1d8381ec853ea31450cbf48d783cf5bfdefc87f8d47d47bcddbd1059e2e9c4d651d57eb420",
            "5a530101aabbccdd020303f581133163515862300a98ead8d1e3b98b503272424d79211185b9c9c2f69e53de268cd50608741650ddee6c149c10d0852d03856116cef38392f86875cf8468384b1741cbd38f8a3cabd409b0"
        )
        val notesFramesHex = listOf(
            "5a5301022468ace0020301a4d6a6ba8a9e6e7a4a56260a1aeefecadac7a7998b796f594b392709fbe97af0353bc280e62b7300e6115656f55fafe990f67639cfc7de304388f86839d1b55f14f997b47140ab5a82a0e724f4",
            "5a5301022468ace00203025017f4c9aa8b735e3d14f7aa8973503d1e96c5ba9b67422d0cebc69963448437615af093fd050e4431f3e7cd5da261bef4c77421e4b993e4a43a79c3c11ceb3820f89e9c0a0e76be352871966d",
            "5a5301022468ace0020303f5a1331143717842102ab8caf8f1c399ab501252626d590131a599e9e2d62783a48c176bf41f25787cad884dcc00d27a21218329fd93a8a8f954065360ae28ecc50e998423343de25856db2bfd"
        )

        verifyMode1VectorSet(authFramesHex, NfcShamirCodec.AppScope.AUTH, NfcShamirCodec.AppScope.NOTES, 0xAABBCCDD.toInt(), expectedKey, passphrase)
        verifyMode1VectorSet(notesFramesHex, NfcShamirCodec.AppScope.NOTES, NfcShamirCodec.AppScope.AUTH, 0x2468ACE0, expectedKey, passphrase)
    }

    private fun verifyMode0VectorSet(
        framesHex: List<String>,
        expectedScope: NfcShamirCodec.AppScope,
        wrongScope: NfcShamirCodec.AppScope,
        expectedSetId: Int,
        expectedKey: String
    ) {
        val rawFrames = framesHex.map { it.hexToBytes() }
        val parsed = rawFrames.map { NfcShamirCodec.parseShareFrame(it).getOrThrow() }

        parsed.forEachIndexed { idx, header ->
            assertEquals(expectedScope, header.appScope)
            assertEquals(expectedSetId, header.setId)
            assertEquals(2, header.threshold)
            assertEquals(3, header.totalShares)
            assertEquals(idx + 1, header.shareIndex)
        }

        // Reconstruct from shares (1, 3) and (2, 3)
        for (pair in listOf(listOf(parsed[0], parsed[2]), listOf(parsed[1], parsed[2]))) {
            val res = NfcShamirCodec.reconstructSyncKey(pair, expectedScope)
            assertTrue("Expected Success for $expectedScope, got $res", res is NfcShamirCodec.ReconstructResult.Success)
            val success = res as NfcShamirCodec.ReconstructResult.Success
            try {
                assertEquals(expectedScope, success.appScope)
                assertEquals(expectedKey, String(success.syncKeyChars))
            } finally {
                Arrays.fill(success.syncKeyChars, '\u0000')
            }
        }

        // Wrong scope must fail
        val wrongScopeResult = NfcShamirCodec.reconstructSyncKey(listOf(parsed[0], parsed[2]), wrongScope)
        assertTrue(wrongScopeResult is NfcShamirCodec.ReconstructResult.Failure)

        // Corrupt CRC32 must fail frame parsing
        val corrupted = rawFrames[0].copyOf().also { it[15] = (it[15].toInt() xor 0x01).toByte() }
        val corruptParse = NfcShamirCodec.parseShareFrame(corrupted)
        assertTrue(corruptParse.isFailure)
        assertTrue(corruptParse.exceptionOrNull() is SecurityException)
    }

    private fun verifyMode1VectorSet(
        framesHex: List<String>,
        expectedScope: NfcShamirCodec.AppScope,
        wrongScope: NfcShamirCodec.AppScope,
        expectedSetId: Int,
        expectedKey: String,
        passphrase: String
    ) {
        val rawFrames = framesHex.map { it.hexToBytes() }
        val parsed = rawFrames.map { NfcShamirCodec.parseShareFrame(it).getOrThrow() }

        parsed.forEachIndexed { idx, header ->
            assertEquals(expectedScope, header.appScope)
            assertEquals(expectedSetId, header.setId)
            assertEquals(2, header.threshold)
            assertEquals(3, header.totalShares)
            assertEquals(idx + 1, header.shareIndex)
        }

        // Missing passphrase returns PassphraseRequired
        val needPass = NfcShamirCodec.reconstructSyncKey(listOf(parsed[0], parsed[2]), expectedScope, null)
        assertEquals(NfcShamirCodec.ReconstructResult.PassphraseRequired(expectedScope, expectedSetId), needPass)

        // Wrong passphrase fails
        val wrongPass = NfcShamirCodec.reconstructSyncKey(
            listOf(parsed[0], parsed[2]),
            expectedScope,
            "WrongPassphrase!".toCharArray()
        )
        assertTrue(wrongPass is NfcShamirCodec.ReconstructResult.Failure)

        // Reconstruct from shares (1, 3) and (2, 3)
        for (pair in listOf(listOf(parsed[0], parsed[2]), listOf(parsed[1], parsed[2]))) {
            val res = NfcShamirCodec.reconstructSyncKey(pair, expectedScope, passphrase.toCharArray())
            assertTrue("Expected Success for $expectedScope, got $res", res is NfcShamirCodec.ReconstructResult.Success)
            val success = res as NfcShamirCodec.ReconstructResult.Success
            try {
                assertEquals(expectedScope, success.appScope)
                assertEquals(expectedKey, String(success.syncKeyChars))
            } finally {
                Arrays.fill(success.syncKeyChars, '\u0000')
            }
        }

        // Wrong scope must fail
        val wrongScopeResult = NfcShamirCodec.reconstructSyncKey(
            listOf(parsed[1], parsed[2]),
            wrongScope,
            passphrase.toCharArray()
        )
        assertTrue(wrongScopeResult is NfcShamirCodec.ReconstructResult.Failure)

        // Corrupt CRC32 must fail frame parsing
        val corrupted = rawFrames[1].copyOf().also { it[rawFrames[1].size - 1] = (it[rawFrames[1].size - 1].toInt() xor 0x80).toByte() }
        val corruptParse = NfcShamirCodec.parseShareFrame(corrupted)
        assertTrue(corruptParse.isFailure)
        assertTrue(corruptParse.exceptionOrNull() is SecurityException)
    }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

    private fun String.hexToBytes(): ByteArray {
        require(length % 2 == 0) { "Hex string must have even length" }
        return ByteArray(length / 2) { i ->
            substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }
}
