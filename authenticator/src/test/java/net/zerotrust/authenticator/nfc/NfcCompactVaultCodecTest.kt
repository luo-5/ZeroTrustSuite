package net.zerotrust.authenticator.nfc

import net.zerotrust.crypto.Base32Codec
import net.zerotrust.authenticator.OtpType
import net.zerotrust.authenticator.TotpAccount
import org.junit.Assert.*
import org.junit.Test
import java.util.Random

class NfcCompactVaultCodecTest {

    private fun buildSampleAccounts(count: Int): List<TotpAccount> {
        // 使用确定性高熵随机 160-bit (20B) 密钥模拟真实不可压缩的 2FA 密钥分布
        val rng = Random(20261202L)
        return (1..count).map { i ->
            val rawSecret = ByteArray(20)
            rng.nextBytes(rawSecret)
            val isHotp = (i == count)
            TotpAccount(
                name = "user$i@gmail.com",
                issuer = if (i % 2 == 0) "Google" else "GitHub",
                secretKey = Base32Codec.encode(rawSecret),
                digits = if (i % 5 == 0) 8 else 6,
                period = if (i % 7 == 0) 60 else 30,
                algorithm = if (i % 6 == 0) "HmacSHA256" else "HmacSHA1",
                otpType = if (isHotp) OtpType.HOTP else OtpType.TOTP,
                counter = if (isHotp) 42L else 0L,
                isPinned = (i == 1)
            )
        }
    }

    @Test
    fun thirteenAccountsFitComfortablyInSingleNtag216AndRoundTripExactly() {
        val accounts = buildSampleAccounts(13)
        val est = NfcCompactVaultCodec.estimateSize(accounts)

        assertEquals("13 个账号应只需 1 张 NTAG216", 1, est.cardsRequired)
        assertTrue(
            "13 个账号首卡 NDEF 体积必须 <= 868B，实际为 ${est.firstCardNdefBytes}B",
            est.firstCardNdefBytes <= NfcCompactVaultCodec.NTAG216_MAX_NDEF_BYTES
        )

        val pass = "OfflineVaultPass2026"
        val cards = NfcCompactVaultCodec.encodeEncryptedVaultCards(
            accounts = accounts,
            passphraseChars = pass.toCharArray(),
            argon2Iterations = 1,
            argon2MemoryKb = 1024,
            argon2Parallelism = 1
        )
        assertEquals(1, cards.size)
        assertTrue(cards[0].estimatedNdefBytes <= NfcCompactVaultCodec.NTAG216_MAX_NDEF_BYTES)

        val parsed = cards.map { NfcCompactVaultCodec.parseVaultShardFrame(it.payloadBytes).getOrThrow() }

        // 错误口令必须解密失败
        val wrong = NfcCompactVaultCodec.decodeEncryptedVaultCards(
            shards = parsed,
            passphraseChars = "WrongPass999".toCharArray(),
            argon2Iterations = 1,
            argon2MemoryKb = 1024,
            argon2Parallelism = 1
        )
        assertTrue(wrong.isFailure)

        // 正确口令精确还原全部字段（含 HOTP counter、SHA256、8 位、60s 周期、置顶状态）
        val restored = NfcCompactVaultCodec.decodeEncryptedVaultCards(
            shards = parsed,
            passphraseChars = pass.toCharArray(),
            argon2Iterations = 1,
            argon2MemoryKb = 1024,
            argon2Parallelism = 1
        ).getOrThrow()

        assertEquals(accounts.size, restored.size)
        for (i in accounts.indices) {
            val a = accounts[i]
            val b = restored[i]
            assertEquals(a.issuer, b.issuer)
            assertEquals(a.name, b.name)
            assertEquals(a.secretKey, b.secretKey)
            assertEquals(a.digits, b.digits)
            assertEquals(a.period, b.period)
            assertEquals(a.algorithm, b.algorithm)
            assertEquals(a.otpType, b.otpType)
            assertEquals(a.counter, b.counter)
            assertEquals(a.isPinned, b.isPinned)
        }
    }

    @Test
    fun largeVaultAutomaticallyShardsAcrossMultipleNtag216AndRestoresOutOfOrder() {
        val accounts = buildSampleAccounts(55)
        val pass = "MultiCardShardingKey!"

        val cards = NfcCompactVaultCodec.encodeEncryptedVaultCards(
            accounts = accounts,
            passphraseChars = pass.toCharArray(),
            argon2Iterations = 1,
            argon2MemoryKb = 1024,
            argon2Parallelism = 1
        )
        assertTrue("55 个账号应自动分卷至多张 NTAG216", cards.size >= 2)
        cards.forEach { card ->
            assertTrue(
                "每张分卷卡 NDEF 体积均必须 <= 868B，实际 ${card.estimatedNdefBytes}B",
                card.estimatedNdefBytes <= NfcCompactVaultCodec.NTAG216_MAX_NDEF_BYTES
            )
        }

        // 模拟用户乱序刷卡（逆序）
        val parsedReversed = cards.reversed().map { NfcCompactVaultCodec.parseVaultShardFrame(it.payloadBytes).getOrThrow() }

        // 少刷一张必须报错
        val incomplete = NfcCompactVaultCodec.decodeEncryptedVaultCards(
            shards = parsedReversed.drop(1),
            passphraseChars = pass.toCharArray(),
            argon2Iterations = 1,
            argon2MemoryKb = 1024,
            argon2Parallelism = 1
        )
        assertTrue(incomplete.isFailure)

        // 乱序刷齐后精确还原全部 55 个账号
        val restored = NfcCompactVaultCodec.decodeEncryptedVaultCards(
            shards = parsedReversed,
            passphraseChars = pass.toCharArray(),
            argon2Iterations = 1,
            argon2MemoryKb = 1024,
            argon2Parallelism = 1
        ).getOrThrow()
        assertEquals(55, restored.size)
        assertEquals(accounts.last().counter, restored.last().counter)
    }

    @Test
    fun estimatedPayloadHonorsShortAndLongNdefOverheadAndMinimumSliceSize() {
        val accounts = buildSampleAccounts(1)
        assertEquals(262, NfcCompactVaultCodec.estimateNdefSize(255))
        assertEquals(266, NfcCompactVaultCodec.estimateNdefSize(256))
        assertThrows(IllegalArgumentException::class.java) {
            NfcCompactVaultCodec.estimateSize(accounts, maxPayloadPerCard = 77)
        }
        assertTrue(NfcCompactVaultCodec.estimateSize(accounts, 130).firstCardNdefBytes <= 137)
        assertTrue(NfcCompactVaultCodec.parseVaultShardFrame(ByteArray(8)).isFailure)
    }
}
