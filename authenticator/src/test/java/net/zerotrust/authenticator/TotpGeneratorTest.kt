package net.zerotrust.authenticator

import org.junit.Assert.*
import org.junit.Test

/**
 * RFC 6238 附录 B 官方测试向量、RFC 4226 附录 D HOTP 测试向量与扩展算法矩阵验证
 */
class TotpGeneratorTest {

    private val secretBase32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ" // "12345678901234567890"

    @Test
    fun testRfc6238Vectors() {
        val testCases = mapOf(
            59L to "287082",
            1111111109L to "081804",
            1111111111L to "050471",
            1234567890L to "005924",
            2000000000L to "279037"
        )

        for ((timestamp, expectedCode) in testCases) {
            val code = TotpGenerator.generateTotp(
                secretBase32 = secretBase32,
                timestampSeconds = timestamp,
                periodSeconds = 30,
                digits = 6,
                algorithm = "HmacSHA1"
            )
            assertEquals("TOTP failed at timestamp $timestamp", expectedCode, code)
        }
    }

    @Test
    fun testEightDigitsAndSha256() {
        val codeSha256 = TotpGenerator.generateTotp(
            secretBase32 = secretBase32,
            timestampSeconds = 1234567890L,
            periodSeconds = 30,
            digits = 8,
            algorithm = "HmacSHA256"
        )
        assertNotNull(codeSha256)
        assertEquals(8, codeSha256.length)

        val codeSha512 = TotpGenerator.generateTotp(
            secretBase32 = secretBase32,
            timestampSeconds = 1234567890L,
            periodSeconds = 60,
            digits = 8,
            algorithm = "HmacSHA512"
        )
        assertNotNull(codeSha512)
        assertEquals(8, codeSha512.length)
    }

    @Test
    fun testOtpUriParserVariations() {
        // 标准 Google 格式
        val u1 = "otpauth://totp/Google:john.doe@gmail.com?secret=JBSWY3DPEBLW64TMMQ&issuer=Google"
        val a1 = OtpUriParser.parse(u1)
        assertNotNull(a1)
        assertEquals("Google", a1!!.issuer)
        assertEquals("john.doe@gmail.com", a1.name)
        assertEquals("JBSWY3DPEBLW64TMMQ", a1.secretKey)
        assertEquals(6, a1.digits)
        assertEquals(30, a1.period)

        // 自定义 8 位 + SHA256 + 60s
        val u2 = "otpauth://totp/AWS:admin?secret=JBSWY3DPEBLW64TMMQ&issuer=AWS&digits=8&period=60&algorithm=SHA256"
        val a2 = OtpUriParser.parse(u2)
        assertNotNull(a2)
        assertEquals("AWS", a2!!.issuer)
        assertEquals(8, a2.digits)
        assertEquals(60, a2.period)
        assertEquals("HmacSHA256", a2.algorithm)

        // 纯密钥直接扫码
        val u3 = "JBSWY3DPEBLW64TMMQ"
        val a3 = OtpUriParser.parse(u3)
        assertNotNull(a3)
        assertEquals("JBSWY3DPEBLW64TMMQ", a3!!.secretKey)
    }

    @Test
    fun testRemainingSeconds() {
        assertEquals(1, TotpGenerator.getRemainingSeconds(59L, 30))
        assertEquals(30, TotpGenerator.getRemainingSeconds(60L, 30))
        assertEquals(15, TotpGenerator.getRemainingSeconds(75L, 30))
        assertEquals(60, TotpGenerator.getRemainingSeconds(120L, 60))
        // period <= 0 防除零保护验证
        assertEquals(1, TotpGenerator.getRemainingSeconds(59L, 0))
    }

    @Test
    fun testRfc4226HotpVectorsAndMigrationRoundtrip() {
        // RFC 4226 Appendix D 官方测试向量 (Secret = "12345678901234567890")
        val expectedHotp = listOf(
            "755224", "287082", "359152", "969429", "338314",
            "254676", "287922", "162583", "399871", "520489"
        )
        for (counter in expectedHotp.indices) {
            val uri = "otpauth://hotp/Yubico:hardware-key?secret=$secretBase32&issuer=Yubico&digits=6&counter=$counter"
            val parsed = OtpUriParser.parse(uri)
            assertNotNull(parsed)
            assertEquals(OtpType.HOTP, parsed!!.otpType)
            assertEquals(counter.toLong(), parsed.counter)
            assertEquals(expectedHotp[counter], TotpGenerator.generateForAccount(parsed))
        }

        // 验证 HOTP 导出为 otpauth:// 与 Google Migration Protobuf 的完整往返无损
        val hotpAccount = TotpAccount(
            name = "hardware-key",
            issuer = "Yubico",
            secretKey = secretBase32,
            digits = 6,
            otpType = OtpType.HOTP,
            counter = 42L
        )
        val reParsedUri = OtpUriParser.parse(hotpAccount.toOtpAuthUri())!!
        assertEquals(OtpType.HOTP, reParsedUri.otpType)
        assertEquals(42L, reParsedUri.counter)

        val migrationUris = GoogleMigrationParser.encodeMigrationUris(listOf(hotpAccount))
        val migrated = GoogleMigrationParser.parse(migrationUris.single()).single()
        assertEquals(OtpType.HOTP, migrated.otpType)
        assertEquals(42L, migrated.counter)
        assertEquals(secretBase32, migrated.secretKey)

        // 验证锁定清理缓存后依然可正常计算，且线程级 Mac 实例被清空重置
        TotpGenerator.clearCache()
        assertEquals(0, TotpGenerator.debugCachedSecretCount())
        assertEquals(0, TotpGenerator.debugCurrentThreadMacCount())
        assertEquals("755224", TotpGenerator.generateTotpForCounter(secretBase32, 0L))
    }

    @Test
    fun testInvalidSecretAndUnsupportedAlgorithmAndConcurrencyWithClearCache() {
        // 1. 无效或空密钥必须返回占位符而不崩溃
        assertEquals("------", TotpGenerator.generateTotp(""))
        assertEquals("------", TotpGenerator.generateTotp("!!@@##"))
        assertEquals("------", TotpGenerator.generateTotpForCounter("", 0L))

        // 2. 底层 generateHotp 对空密钥与非法算法必须明确抛 IllegalArgumentException
        assertThrows(IllegalArgumentException::class.java) {
            TotpGenerator.generateHotp(ByteArray(0), 0L)
        }
        assertThrows(IllegalArgumentException::class.java) {
            TotpGenerator.generateHotp("12345678901234567890".toByteArray(Charsets.US_ASCII), 0L, algorithm = "HmacMD2")
        }

        // 3. 并发调用期间穿插 clearCache() 绝不应破坏正在计算或缓存的密钥字节
        val rfcSecretBase32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        val threads = mutableListOf<Thread>()
        val errors = java.util.Collections.synchronizedList(mutableListOf<Throwable>())
        repeat(4) {
            threads += Thread {
                try {
                    repeat(150) { idx ->
                        val code = TotpGenerator.generateTotp(rfcSecretBase32, timestampSeconds = 59L)
                        if (code != "287082") {
                            throw AssertionError("并发计算第 $idx 次结果异常: $code")
                        }
                    }
                } catch (t: Throwable) {
                    errors.add(t)
                }
            }
        }
        threads += Thread {
            try {
                repeat(40) {
                    TotpGenerator.clearCache()
                    Thread.yield()
                }
            } catch (t: Throwable) {
                errors.add(t)
            }
        }
        threads.forEach { it.start() }
        threads.forEach { it.join() }
        assertTrue("并发 clearCache 测试出现异常: $errors", errors.isEmpty())
    }

    @Test
    fun clearCacheReleasesMacStateAcrossWorkerThreads() {
        val workers = List(3) { java.util.concurrent.Executors.newSingleThreadExecutor() }
        try {
            workers.forEach { worker ->
                assertEquals(1, worker.submit<Int> {
                    TotpGenerator.generateTotp("JBSWY3DP", 30)
                    TotpGenerator.debugCurrentThreadMacCount()
                }.get())
            }
            TotpGenerator.clearCache()
            workers.forEach { worker ->
                assertEquals(0, worker.submit<Int> { TotpGenerator.debugCurrentThreadMacCount() }.get())
            }
            assertEquals(0, TotpGenerator.debugCachedSecretCount())
        } finally {
            workers.forEach { it.shutdownNow() }
        }
    }
}
