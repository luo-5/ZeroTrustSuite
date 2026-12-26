package net.zerotrust.authenticator

import org.junit.Assert.*
import org.junit.Test

class OtpUriParserTest {

    @Test
    fun testTotpParameterDecodingAndBoundsClamping() {
        val uri = "otpauth://totp/CloudProvider:alice%2Bops%40example.com?secret=jbsw-y3dp%20ehpk%203prp==&issuer=CorpCloud&digits=9&period=600&algorithm=SHA256"
        val acc = OtpUriParser.parse(uri)
        assertNotNull(acc)
        acc!!
        assertEquals(OtpType.TOTP, acc.otpType)
        assertEquals("CorpCloud", acc.issuer)
        assertEquals("alice+ops@example.com", acc.name)
        assertEquals("JBSWY3DPEHPK3PRP", acc.secretKey)
        assertEquals("HmacSHA256", acc.algorithm)
        assertEquals(8, acc.digits) // 9 -> coerced to max 8
        assertEquals(300, acc.period) // 600 -> coerced to max 300
    }

    @Test
    fun testHotpAndPathIssuerFallback() {
        val uri = "otpauth://hotp/Yubico:token-1?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&counter=19&algorithm=SHA512&digits=4&period=-5"
        val acc = OtpUriParser.parse(uri)
        assertNotNull(acc)
        acc!!
        assertEquals(OtpType.HOTP, acc.otpType)
        assertEquals("Yubico", acc.issuer)
        assertEquals("token-1", acc.name)
        assertEquals(19L, acc.counter)
        assertEquals("HmacSHA512", acc.algorithm)
        assertEquals(6, acc.digits) // 4 -> coerced to min 6
        assertEquals(30, acc.period) // <=0 -> defaults to 30
    }

    @Test
    fun testInvalidAndRawBase32Inputs() {
        assertNull(OtpUriParser.parse("otpauth://totp/NoSecret"))
        assertNull(OtpUriParser.parse("otpauth://totp/BadSecret?secret=1890!!!!"))
        assertNull(OtpUriParser.parse("otpauth://totp/missingSlashAndQuery"))
        assertNull(OtpUriParser.parse("JBSWY3D")) // < 8 chars rejected as accidental text
        assertNull(OtpUriParser.parse("https://example.com"))

        // 合法纯 Base32 密钥回退
        val rawParsed = OtpUriParser.parse("JBSWY3DPEHPK3PRP")
        assertNotNull(rawParsed)
        assertEquals(OtpType.TOTP, rawParsed!!.otpType)
        assertEquals("JBSWY3DPEHPK3PRP", rawParsed.secretKey)
    }

    @Test
    fun testMigrationBatchMultiPageAndCorruptInputGraceful() {
        val sampleAccounts = (1..10).map { i ->
            TotpAccount(
                name = "user$i@corp.local",
                issuer = "Service$i",
                secretKey = "JBSWY3DPEHPK3PRP",
                digits = if (i % 2 == 0) 8 else 6,
                algorithm = if (i % 3 == 0) "HmacSHA256" else "HmacSHA1",
                otpType = if (i % 4 == 0) OtpType.HOTP else OtpType.TOTP,
                counter = if (i % 4 == 0) i.toLong() * 5 else 0L
            )
        }

        val batchUris = GoogleMigrationParser.encodeMigrationUris(sampleAccounts, maxPerBatch = 4)
        assertEquals(3, batchUris.size)

        val decoded = batchUris.flatMap { OtpUriParser.parseBatch(it) }
        assertEquals(10, decoded.size)
        for (i in sampleAccounts.indices) {
            assertEquals(sampleAccounts[i].issuer, decoded[i].issuer)
            assertEquals(sampleAccounts[i].digits, decoded[i].digits)
            assertEquals(sampleAccounts[i].algorithm, decoded[i].algorithm)
            assertEquals(sampleAccounts[i].otpType, decoded[i].otpType)
            assertEquals(sampleAccounts[i].counter, decoded[i].counter)
        }

        // 损坏/截断 Base64 或非迁移 URI 不应崩溃
        assertTrue(OtpUriParser.parseBatch("otpauth-migration://offline?data=###INVALID###").isEmpty())
        assertTrue(OtpUriParser.parseBatch("otpauth-migration://offline").isEmpty())
        assertTrue(OtpUriParser.parseBatch("   ").isEmpty())
    }

    @Test
    fun unicodeLabelsAndWrappedSecretsPreservePeriodAndAlgorithm() {
        for (period in listOf(15, 60, 0, -1)) {
            val account = OtpUriParser.parse(
                "otpauth://totp/测试%3A演示%20A?secret=jbsw%09-y3dp%0A&algorithm=SHA512&digits=8&period=$period"
            )!!
            assertEquals("测试", account.issuer)
            assertEquals("演示 A", account.name)
            assertEquals("JBSWY3DP", account.secretKey)
            assertEquals(if (period > 0) period else 30, account.period)
            assertEquals(8, account.digits)
            assertEquals("HmacSHA512", account.algorithm)
        }
        assertNull(OtpUriParser.parse("otpauth://totp/test?secret=MZXW6&algorithm=unsupported"))
    }

    @Test
    fun migrationRejectsBrokenEncodingAndIncompleteRecordsWithoutPartialImports() {
        val prefix = "otpauth-migration://offline?data="
        assertTrue(OtpUriParser.parseBatch(prefix + "%").isEmpty())
        val accounts = (1..35).map { TotpAccount(name = "item$it", issuer = "test", secretKey = "JBSWY3DP") }
        val pages = GoogleMigrationParser.encodeMigrationUris(accounts)
        assertEquals(accounts.map { it.name }, pages.flatMap(OtpUriParser::parseBatch).map { it.name })
        val cutPage = java.net.URLDecoder.decode(pages.last().removePrefix(prefix), "UTF-8")
        val raw = java.util.Base64.getDecoder().decode(cutPage)
        try {
            val cut = raw.copyOf(raw.size - 1)
            try {
                assertTrue(OtpUriParser.parseBatch(prefix + java.util.Base64.getEncoder().encodeToString(cut)).isEmpty())
            } finally {
                cut.fill(0)
            }
        } finally {
            raw.fill(0)
        }
    }

    @Test
    fun unsupportedDisplayWidthUsesSixDigitFallback() {
        assertEquals(6, TotpGenerator.generateTotpForCounter("JBSWY3DP", 1, digits = 10).length)
    }
}
