package net.zerotrust.crypto

import org.junit.Assert.*
import org.junit.Test

class AeadCipherTest {

    @Test
    fun testAeadEncryptionDecryptionRoundtrip() {
        val password = "StrongMasterPassword99#".toCharArray()
        val salt = Argon2Kdf.generateSalt(16)
        val key = Argon2Kdf.deriveKey(password, salt)

        val plaintext = "机密备忘录: 这是高度敏感的2FA种子与私钥内容 2026".toByteArray(Charsets.UTF_8)
        val ciphertext = AeadCipher.encrypt(plaintext, key)

        assertNotNull(ciphertext)
        assertTrue(ciphertext.size > plaintext.size)

        val decrypted = AeadCipher.decrypt(ciphertext, key)
        assertArrayEquals(plaintext, decrypted)
        assertEquals("机密备忘录: 这是高度敏感的2FA种子与私钥内容 2026", String(decrypted, Charsets.UTF_8))

        key.close()
    }

    @Test
    fun testSingleBitTamperDetection() {
        val rawKey = ByteArray(32)
        java.security.SecureRandom().nextBytes(rawKey)
        val key = SecureBytes(rawKey)

        val plaintext = "Hello World Security".toByteArray(Charsets.UTF_8)
        val ciphertext = AeadCipher.encrypt(plaintext, key)

        // 翻转密文尾部的单比特 (Bit Flip Tampering Attack)
        ciphertext[ciphertext.size - 1] = (ciphertext[ciphertext.size - 1].toInt() xor 0x01).toByte()

        try {
            AeadCipher.decrypt(ciphertext, key)
            fail("单比特篡改应当触发 AEAD 认证标签校验失败抛出异常！")
        } catch (e: Exception) {
            // 预期抛出 SecurityException 或 BadPaddingException / AEADBadTagException
            assertTrue(e.message?.contains("篡改") == true || e is SecurityException)
        }

        key.close()
    }
}
