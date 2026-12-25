package net.zerotrust.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom
import java.util.Base64

/**
 * Wave 1 (:core-crypto v3.0) comprehensive pure-JVM security primitive tests.
 */
class Wave1SecurityPrimitivesTest {

    // --- 1. SecureBytes encapsulation & use-after-close guards ---

    @Test
    fun secureBytes_zeroizesOnCloseAndRejectsUseAfterClose() {
        val backing = ByteArray(32) { (it + 1).toByte() }
        val secure = SecureBytes(backing)

        assertFalse(secure.isDestroyed)
        assertEquals(32, secure.size)
        assertEquals(32, secure.length)

        val copy1 = secure.copyBytes()
        val copy2 = secure.copyData()
        assertArrayEquals(backing, copy1)
        assertArrayEquals(backing, copy2)

        val firstByte = secure.useBytes { raw -> raw[0] }
        assertEquals(1.toByte(), firstByte)

        secure.close()
        assertTrue(secure.isDestroyed)
        for (b in backing) {
            assertEquals(0.toByte(), b)
        }

        val err1 = assertThrows(IllegalStateException::class.java) { secure.copyBytes() }
        assertTrue(err1.message!!.contains("already been destroyed"))

        val err2 = assertThrows(IllegalStateException::class.java) { secure.copyData() }
        assertTrue(err2.message!!.contains("already been destroyed"))

        val err3 = assertThrows(IllegalStateException::class.java) { secure.useBytes { it.size } }
        assertTrue(err3.message!!.contains("already been destroyed"))

        // Companion helper must wipe backing array even if block throws
        val temp = ByteArray(16) { 0x7F }
        assertThrows(RuntimeException::class.java) {
            SecureBytes.use(temp) { raw ->
                assertEquals(0x7F.toByte(), raw[0])
                throw RuntimeException("simulated failure")
            }
        }
        for (b in temp) {
            assertEquals(0.toByte(), b)
        }
    }

    // --- 2. AeadCipher V2 AAD enforcement & key validation ---

    @Test
    fun aeadCipher_v2EnforcesMandatoryAadAndRejectsWrongAadOrKeySize() {
        val rawKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val plaintext = "ZeroTrust-Wave1-Secret-Payload".toByteArray(Charsets.UTF_8)
        val aad = "ZT_CONTEXT:VAULT_V2".toByteArray(Charsets.UTF_8)
        val wrongAad = "ZT_CONTEXT:OTHER_V2".toByteArray(Charsets.UTF_8)

        SecureBytes(rawKey).use { key ->
            // encryptV2 rejects empty AAD
            assertThrows(IllegalArgumentException::class.java) {
                AeadCipher.encryptV2(plaintext, key, ByteArray(0))
            }

            val cipherV2 = AeadCipher.encryptV2(plaintext, key, aad)
            assertEquals(AeadCipher.CIPHER_VERSION_V2, cipherV2[0])

            // Decrypt with matching AAD succeeds
            assertArrayEquals(plaintext, AeadCipher.decrypt(cipherV2, key, aad))

            // Decrypt V2 with null or empty AAD must fail
            assertThrows(SecurityException::class.java) {
                AeadCipher.decrypt(cipherV2, key, null)
            }
            assertThrows(SecurityException::class.java) {
                AeadCipher.decrypt(cipherV2, key, ByteArray(0))
            }

            // Decrypt V2 with wrong AAD must fail
            assertThrows(SecurityException::class.java) {
                AeadCipher.decrypt(cipherV2, key, wrongAad)
            }
        }

        // Wrong key size (!= 32 bytes) rejected on encrypt & decrypt
        SecureBytes(ByteArray(16) { 0x11 }).use { shortKey ->
            assertThrows(IllegalArgumentException::class.java) {
                AeadCipher.encrypt(plaintext, shortKey)
            }
            assertThrows(IllegalArgumentException::class.java) {
                AeadCipher.encryptV2(plaintext, shortKey, aad)
            }
        }

        // Destroyed SecureBytes rejected on encrypt & decrypt
        val destroyed = SecureBytes(ByteArray(32) { 0x22 })
        destroyed.close()
        assertThrows(IllegalStateException::class.java) {
            AeadCipher.encryptV2(plaintext, destroyed, aad)
        }
    }

    // --- 3. KeystoreBlobStore V2 frame layout & bounds protection ---

    @Test
    fun keystoreBlobStore_v2FramePackUnpackAndBoundsProtection() {
        val iv12 = ByteArray(12) { (it + 1).toByte() }
        val iv32 = ByteArray(32) { (0x20 + it).toByte() }
        val cipher = ByteArray(32) { (0xB0 + it).toByte() }

        val packedV2 = KeystoreBlobStore.packFrameV2(iv12, cipher)
        assertTrue(KeystoreBlobStore.isV2Frame(packedV2))
        assertEquals('Z'.code.toByte(), packedV2[0])
        assertEquals('T'.code.toByte(), packedV2[1])
        assertEquals('K'.code.toByte(), packedV2[2])
        assertEquals(0x02.toByte(), packedV2[3])
        assertEquals(12.toByte(), packedV2[4])

        val (unpackedIv, unpackedCipher) = KeystoreBlobStore.unpackFrameV2(packedV2)
        assertArrayEquals(iv12, unpackedIv)
        assertArrayEquals(cipher, unpackedCipher)

        // Upper boundary: 32-byte IV
        val packed32 = KeystoreBlobStore.packFrameV2(iv32, cipher)
        val (unpackedIv32, unpackedCipher32) = KeystoreBlobStore.unpackFrameV2(packed32)
        assertArrayEquals(iv32, unpackedIv32)
        assertArrayEquals(cipher, unpackedCipher32)

        // V1 frame is NOT detected as V2
        val packedV1 = KeystoreBlobStore.packFrame(iv12, cipher)
        assertFalse(KeystoreBlobStore.isV2Frame(packedV1))
        assertThrows(SecurityException::class.java) {
            KeystoreBlobStore.unpackFrameV2(packedV1)
        }

        // Invalid IV lengths in packFrameV2
        assertThrows(IllegalArgumentException::class.java) {
            KeystoreBlobStore.packFrameV2(ByteArray(11), cipher)
        }
        assertThrows(IllegalArgumentException::class.java) {
            KeystoreBlobStore.packFrameV2(ByteArray(33), cipher)
        }

        // Too short V2 frame
        assertThrows(SecurityException::class.java) {
            KeystoreBlobStore.unpackFrameV2(byteArrayOf(0x5A, 0x54, 0x4B, 0x02, 12, 1, 2, 3))
        }

        // Corrupt V2 header with ivLen = 11 or 33 or 255
        for (badIvLen in listOf(0, 11, 33, 255)) {
            val badFrame = ByteArray(5 + 32 + 16)
            badFrame[0] = 0x5A
            badFrame[1] = 0x54
            badFrame[2] = 0x4B
            badFrame[3] = 0x02
            badFrame[4] = badIvLen.toByte()
            assertThrows(SecurityException::class.java) {
                KeystoreBlobStore.unpackFrameV2(badFrame)
            }
        }
    }

    // --- 4. SyncKeyStore 120-bit key generation & entropy assessment ---

    @Test
    fun syncKeyStore_120BitRandomKeyFormatAndEntropyAssessment() {
        assertEquals(12, SyncKeyStore.MIN_CUSTOM_KEY_LENGTH)

        val k1 = SyncKeyStore.generateRandomSyncKey()
        val k2 = SyncKeyStore.generateRandomSyncKey()
        assertEquals(32, k1.length) // "ZT-" (3) + 6*4 (24) + 5 hyphens = 32
        assertTrue(k1.matches(Regex("^ZT-[A-Z2-7]{4}(-[A-Z2-7]{4}){5}$")))
        assertNotEquals(k1, k2)

        // Generated 120-bit random keys must score CRYPTO_GRADE
        assertEquals(SyncKeyStore.KeyStrength.CRYPTO_GRADE, SyncKeyStore.assessKeyEntropy(k1.toCharArray()))
        assertEquals(SyncKeyStore.KeyStrength.CRYPTO_GRADE, SyncKeyStore.assessKeyEntropy(k2.toCharArray()))

        // Weak keys
        assertEquals(SyncKeyStore.KeyStrength.WEAK, SyncKeyStore.assessKeyEntropy("123456".toCharArray()))
        assertEquals(SyncKeyStore.KeyStrength.WEAK, SyncKeyStore.assessKeyEntropy("aaaaaaaaaaaa".toCharArray()))
        assertEquals(SyncKeyStore.KeyStrength.WEAK, SyncKeyStore.assessKeyEntropy("123456789012".toCharArray()))
        assertEquals(SyncKeyStore.KeyStrength.WEAK, SyncKeyStore.assessKeyEntropy("abababababab".toCharArray()))

        // Moderate / Strong custom passphrases
        val moderateStrength = SyncKeyStore.assessKeyEntropy("SecretPass99".toCharArray())
        assertTrue(
            "Expected at least MODERATE for mixed 12-char key, got $moderateStrength",
            moderateStrength.ordinal >= SyncKeyStore.KeyStrength.MODERATE.ordinal
        )

        val strongStrength = SyncKeyStore.assessKeyEntropy("MyVault!Pass#2026".toCharArray())
        assertTrue(
            "Expected at least STRONG for complex 17-char passphrase, got $strongStrength",
            strongStrength.ordinal >= SyncKeyStore.KeyStrength.STRONG.ordinal
        )
    }

    // --- 5. PinHasher V3 self-describing format & strict size bounds ---

    @Test
    fun pinHasher_v3SelfDescribingAndStrictSizeBounds() {
        val pin = "642918".toCharArray()
        val hashV3 = PinHasher.hashPin(pin)

        assertTrue(hashV3.startsWith("v3\$m=16384,t=2,p=2\$"))
        assertTrue(PinHasher.isV3Hash(hashV3))
        assertTrue(PinHasher.isModernHash(hashV3))
        assertFalse(PinHasher.isV2Hash(hashV3))

        assertTrue(PinHasher.verifyPin(pin, hashV3))
        assertTrue(PinHasher.verifyPinV3(pin, hashV3))
        assertFalse(PinHasher.verifyPin("642919".toCharArray(), hashV3))

        // V2 golden vector still verified via both verifyPin & verifyPinV2
        val v2Vector = "v2\$MDEyMzQ1Njc4OTo7PD0+Pw==\$VtvDNovSFUxfX4tu2It1eRHaf5CZHtwf6i3Y23qYQK4="
        assertTrue(PinHasher.isV2Hash(v2Vector))
        assertTrue(PinHasher.isModernHash(v2Vector))
        assertTrue(PinHasher.verifyPin("8888".toCharArray(), v2Vector))
        assertTrue(PinHasher.verifyPinV2("8888".toCharArray(), v2Vector))

        // Strict size bounds on V2: wrong salt length (8B) or wrong hash length (64B) must be rejected cleanly
        val badSaltB64 = Base64.getEncoder().encodeToString(ByteArray(8) { 1 })
        val goodSaltB64 = Base64.getEncoder().encodeToString(ByteArray(16) { 1 })
        val badHashB64 = Base64.getEncoder().encodeToString(ByteArray(64) { 2 })
        val goodHashB64 = Base64.getEncoder().encodeToString(ByteArray(32) { 2 })

        assertFalse(PinHasher.verifyPinV2(pin, "v2\$$badSaltB64\$$goodHashB64"))
        assertFalse(PinHasher.verifyPinV2(pin, "v2\$$goodSaltB64\$$badHashB64"))

        // Strict bounds on V3: DoS params (m=99999999) or wrong salt/hash sizes must be rejected cleanly
        assertFalse(PinHasher.verifyPin(pin, "v3\$m=99999999,t=2,p=2\$$goodSaltB64\$$goodHashB64"))
        assertFalse(PinHasher.verifyPin(pin, "v3\$m=16384,t=99,p=2\$$goodSaltB64\$$goodHashB64"))
        assertFalse(PinHasher.verifyPin(pin, "v3\$m=16384,t=2,p=2\$$badSaltB64\$$goodHashB64"))
        assertFalse(PinHasher.verifyPin(pin, "v3\$m=16384,t=2,p=2\$$goodSaltB64\$$badHashB64"))
    }
}
