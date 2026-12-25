package net.zerotrust.crypto

import org.junit.Assert.*
import org.junit.Test

class Argon2Test {

    @Test
    fun testArgon2KeyDerivationDeterminism() {
        val password = "SuperSecretPassword123!".toCharArray()
        val salt = Argon2Kdf.generateSalt(16)
        assertEquals(16, salt.size)

        // 相同密码与盐派生结果必须严格一致
        val dek1 = Argon2Kdf.deriveKey(password, salt)
        val dek2 = Argon2Kdf.deriveKey(password, salt)

        assertEquals(32, dek1.length)
        assertEquals(32, dek2.length)
        dek1.useBytes { b1 ->
            dek2.useBytes { b2 ->
                assertArrayEquals(b1, b2)
            }
        }

        dek1.close()
        dek2.close()
    }

    @Test
    fun testMemoryZeroization() {
        val raw = ByteArray(32) { 0x5A.toByte() }
        val secureBytes = SecureBytes(raw)
        assertEquals(32, secureBytes.length)
        secureBytes.close()

        // 验证关闭后物理抹零并阻止二次访问
        assertTrue(secureBytes.isDestroyed)
        for (b in raw) {
            assertEquals(0.toByte(), b)
        }
    }
}
