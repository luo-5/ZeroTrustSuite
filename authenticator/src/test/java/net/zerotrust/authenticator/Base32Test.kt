package net.zerotrust.authenticator

import net.zerotrust.crypto.Base32Codec
import org.junit.Assert.*
import org.junit.Test

class Base32Test {

    @Test
    fun testBase32DecodingStandard() {
        // "Hello!" -> JBSWY3DPEBLW64TMMQ====== -> JBSWY3DP
        val input = "JBSWY3DP"
        val decoded = Base32Codec.decode(input)
        assertEquals("Hello", String(decoded, Charsets.US_ASCII))
    }

    @Test
    fun testBase32WithSpacesAndDashes() {
        val formatted = "JBSW-Y3DP "
        val decoded = Base32Codec.decode(formatted)
        assertEquals("Hello", String(decoded, Charsets.US_ASCII))
    }

    @Test
    fun testEmptyInput() {
        val decoded = Base32Codec.decode("")
        assertEquals(0, decoded.size)
    }

    @Test(expected = IllegalArgumentException::class)
    fun testIllegalCharacters() {
        Base32Codec.decode("INVALID1890!")
    }
}
