package net.zerotrust.authenticator

import net.zerotrust.crypto.Base32Codec
import org.junit.Assert.*
import org.junit.Test

class GoogleMigrationTest {

    @Test
    fun testParseGoogleMigrationUrl() {
        // Sample otpauth-migration URL containing Google: user@gmail.com, secret=JBSWY3DPEHPK3PRP
        val url = "otpauth-migration://offline?data=CioKCkhlbGxvId6tvi8SDnVzZXJAZ21haWwuY29tGgZHb29nbGUgASgBMAI%3D"

        assertTrue(GoogleMigrationParser.isMigrationUri(url))

        val accounts = GoogleMigrationParser.parse(url)
        assertEquals(1, accounts.size)
        val acc = accounts[0]
        assertEquals("Google", acc.issuer)
        assertEquals("user@gmail.com", acc.name)
        assertEquals("JBSWY3DPEHPK3PRP", acc.secretKey)
        assertEquals(6, acc.digits)
        assertEquals(30, acc.period)
        assertEquals("HmacSHA1", acc.algorithm)
    }

    @Test
    fun testOtpUriParserBatch() {
        val migrationUrl = "otpauth-migration://offline?data=CioKCkhlbGxvId6tvi8SDnVzZXJAZ21haWwuY29tGgZHb29nbGUgASgBMAI%3D"
        val list = OtpUriParser.parseBatch(migrationUrl)
        assertEquals(1, list.size)
        assertEquals("Google", list[0].issuer)

        val singleUrl = "otpauth://totp/GitHub:octocat?secret=JBSWY3DPEHPK3PRP"
        val singleList = OtpUriParser.parseBatch(singleUrl)
        assertEquals(1, singleList.size)
        assertEquals("GitHub", singleList[0].issuer)
    }

    @Test
    fun testBase32EncodeDecodeRoundTrip() {
        val original = "HelloWorld123!".toByteArray(Charsets.UTF_8)
        val encoded = Base32Codec.encode(original)
        val decoded = Base32Codec.decode(encoded)
        assertArrayEquals(original, decoded)
    }
}
