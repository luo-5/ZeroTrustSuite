package net.zerotrust.crypto

import org.junit.Assert.*
import org.junit.Test
import java.nio.ByteBuffer

class CoreSecurityPrimitivesTest {

    @Test
    fun testKeystoreBlobStoreFrameRoundtripAndBoundsProtection() {
        val iv = ByteArray(12) { (it + 1).toByte() }
        val cipherWithTag = ByteArray(32) { (0xA0 + it).toByte() }

        val packed = KeystoreBlobStore.packFrame(iv, cipherWithTag)
        val (unpackedIv, unpackedCipher) = KeystoreBlobStore.unpackFrame(packed)
        assertArrayEquals(iv, unpackedIv)
        assertArrayEquals(cipherWithTag, unpackedCipher)

        // 1. 过短损坏帧必须直接拦截，禁止崩溃
        assertThrows(SecurityException::class.java) {
            KeystoreBlobStore.unpackFrame(ByteArray(10))
        }

        // 2. 伪造超大 ivLen (如 2GB) 必须被边界校验拦截，严禁触发 OutOfMemoryError
        val maliciousHeader = ByteBuffer.allocate(40).apply {
            putInt(Int.MAX_VALUE)
        }.array()
        assertThrows(SecurityException::class.java) {
            KeystoreBlobStore.unpackFrame(maliciousHeader)
        }

        // 3. 负数 ivLen 必须拦截
        val negativeHeader = ByteBuffer.allocate(40).apply {
            putInt(-12)
        }.array()
        assertThrows(SecurityException::class.java) {
            KeystoreBlobStore.unpackFrame(negativeHeader)
        }
    }

    @Test
    fun testSyncKeyGenerationAndDomainSeparatedTokens() {
        val k1 = SyncKeyStore.generateRandomSyncKey()
        val k2 = SyncKeyStore.generateRandomSyncKey()

        assertTrue("生成的随机同步密钥应符合 ZT- 分组格式: $k1", k1.matches(Regex("^ZT-[A-Z2-7]{4}(-[A-Z2-7]{4}){5}$")))
        assertNotEquals("CSPRNG 连续生成的随机密钥绝不应相同", k1, k2)

        val keyChars = k1.toCharArray()
        val vaultAuth = SyncKeyStore.deriveVaultId(keyChars, "authenticator")
        val tokenAuth = SyncKeyStore.deriveAuthToken(keyChars, "authenticator")
        val vaultNotes = SyncKeyStore.deriveVaultId(keyChars, "secure-notes")

        assertEquals(64, vaultAuth.length)
        assertEquals(64, tokenAuth.length)
        assertNotEquals("VaultId 与 AuthToken 必须严格域分离", vaultAuth, tokenAuth)
        assertNotEquals("验证器与记事本不同命名空间的分桶 ID 必须完全隔离", vaultAuth, vaultNotes)
    }

    @Test
    fun testPinHasherArgon2idRoundtrip() {
        val pin = "258096".toCharArray()
        val wrongPin = "258097".toCharArray()

        val hash = PinHasher.hashPin(pin)
        assertTrue(PinHasher.isModernHash(hash))
        assertTrue(PinHasher.isV3Hash(hash))
        assertTrue(PinHasher.verifyPin(pin, hash))
        assertFalse(PinHasher.verifyPin(wrongPin, hash))
        assertFalse(PinHasher.verifyPin(pin, "legacy_sha256_hex_string"))
        assertFalse(PinHasher.verifyPin(pin, "v2\$bad_base64"))
    }
}

