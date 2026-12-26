package net.zerotrust.crypto

import org.junit.Assert.*
import org.junit.Test
import java.security.SecureRandom
import java.util.Arrays

class ShamirAndNfcCodecTest {

    @Test
    fun gf256InverseAndMultiplyIdentityHoldForAllNonZeroElements() {
        for (a in 1..255) {
            val inv = ShamirSecretSharing.gfInv(a)
            assertEquals("a * a^-1 must equal 1 for a=$a", 1, ShamirSecretSharing.gfMul(a, inv))
            assertEquals("a * 0 must equal 0", 0, ShamirSecretSharing.gfMul(a, 0))
            assertEquals("a * 1 must equal a", a, ShamirSecretSharing.gfMul(a, 1))
        }
    }

    @Test
    fun shamirSplitAndCombineWorksAcrossAllSubsetCombinations() {
        val secret = ByteArray(64)
        SecureRandom().nextBytes(secret)

        // 1-of-1
        val single = ShamirSecretSharing.split(secret, threshold = 1, totalShares = 1)
        assertArrayEquals(secret, ShamirSecretSharing.combine(single))

        // 2-of-3: 任意两份均应精确恢复，单份不等于原文
        val shares2of3 = ShamirSecretSharing.split(secret, threshold = 2, totalShares = 3)
        assertEquals(3, shares2of3.size)
        assertFalse(shares2of3[0].data.contentEquals(secret))
        assertArrayEquals(secret, ShamirSecretSharing.combine(listOf(shares2of3[0], shares2of3[1])))
        assertArrayEquals(secret, ShamirSecretSharing.combine(listOf(shares2of3[0], shares2of3[2])))
        assertArrayEquals(secret, ShamirSecretSharing.combine(listOf(shares2of3[1], shares2of3[2])))
        // 逆序输入同样精确还原
        assertArrayEquals(secret, ShamirSecretSharing.combine(listOf(shares2of3[2], shares2of3[0])))

        // 3-of-5: 验证多组 3 份子集
        val shares3of5 = ShamirSecretSharing.split(secret, threshold = 3, totalShares = 5)
        assertArrayEquals(secret, ShamirSecretSharing.combine(listOf(shares3of5[0], shares3of5[2], shares3of5[4])))
        assertArrayEquals(secret, ShamirSecretSharing.combine(listOf(shares3of5[3], shares3of5[1], shares3of5[4])))
    }

    @Test
    fun nfcShamirPassphraseModeFitsNtag213AndEnforcesSecurityChecks() {
        val syncKey = "ZT-9A7K-4M2P-8X5Q-3R6W-7N2V" // 标准 27 字节随机同步密钥
        val pass = "StrongCardPass!2026"

        val cards = NfcShamirCodec.createShareCards(
            syncKeyChars = syncKey.toCharArray(),
            appScope = NfcShamirCodec.AppScope.AUTH,
            threshold = 2,
            totalShares = 3,
            passphraseChars = pass.toCharArray(),
            // 单测使用低内存参数以加速 JVM 测试，生产默认 64MB
            argon2Iterations = 1,
            argon2MemoryKb = 1024,
            argon2Parallelism = 1
        )
        assertEquals(3, cards.size)

        // 严格校验 NTAG213 137 字节净荷预算
        for (c in cards) {
            assertTrue(
                "NTAG213 单卡 NDEF 体积必须 <= 137B，实际为 ${c.estimatedNdefBytes}B",
                c.estimatedNdefBytes <= NfcShamirCodec.NTAG213_MAX_NDEF_BYTES
            )
        }
        assertEquals(
            cards.first().estimatedNdefBytes,
            NfcShamirCodec.estimateNdefBytes(syncKey.toByteArray().size, passphraseProtected = true)
        )

        val parsed = cards.map { NfcShamirCodec.parseShareFrame(it.payloadBytes).getOrThrow() }

        // 1) 未给口令时必须返回 PassphraseRequired
        val needPass = NfcShamirCodec.reconstructSyncKey(
            collectedShares = listOf(parsed[0], parsed[2]),
            expectedScope = NfcShamirCodec.AppScope.AUTH,
            passphraseChars = null,
            argon2Iterations = 1,
            argon2MemoryKb = 1024,
            argon2Parallelism = 1
        )
        assertTrue(needPass is NfcShamirCodec.ReconstructResult.PassphraseRequired)

        // 2) 错口令必须失败
        val wrongPass = NfcShamirCodec.reconstructSyncKey(
            collectedShares = listOf(parsed[1], parsed[2]),
            expectedScope = NfcShamirCodec.AppScope.AUTH,
            passphraseChars = "WrongPass123".toCharArray(),
            argon2Iterations = 1,
            argon2MemoryKb = 1024,
            argon2Parallelism = 1
        )
        assertTrue(wrongPass is NfcShamirCodec.ReconstructResult.Failure)

        // 3) 跨作用域（把 Auth 卡刷进 Notes）必须拒绝
        val wrongScope = NfcShamirCodec.reconstructSyncKey(
            collectedShares = listOf(parsed[0], parsed[1]),
            expectedScope = NfcShamirCodec.AppScope.NOTES,
            passphraseChars = pass.toCharArray(),
            argon2Iterations = 1,
            argon2MemoryKb = 1024,
            argon2Parallelism = 1
        )
        assertTrue(wrongScope is NfcShamirCodec.ReconstructResult.Failure)

        // 4) 重复刷同一张分片卡必须拒绝
        val duplicate = NfcShamirCodec.reconstructSyncKey(
            collectedShares = listOf(parsed[0], parsed[0]),
            expectedScope = NfcShamirCodec.AppScope.AUTH,
            passphraseChars = pass.toCharArray(),
            argon2Iterations = 1,
            argon2MemoryKb = 1024,
            argon2Parallelism = 1
        )
        assertTrue(duplicate is NfcShamirCodec.ReconstructResult.Failure)

        // 5) 正确口令 + 任意 2 张精确还原
        val ok = NfcShamirCodec.reconstructSyncKey(
            collectedShares = listOf(parsed[2], parsed[0]),
            expectedScope = NfcShamirCodec.AppScope.AUTH,
            passphraseChars = pass.toCharArray(),
            argon2Iterations = 1,
            argon2MemoryKb = 1024,
            argon2Parallelism = 1
        )
        assertTrue(ok is NfcShamirCodec.ReconstructResult.Success)
        val recovered = (ok as NfcShamirCodec.ReconstructResult.Success).syncKeyChars
        try {
            assertEquals(syncKey, String(recovered))
        } finally {
            Arrays.fill(recovered, '\u0000')
        }

        // 6) 单比特篡改必须被 CRC32 立即拦截
        val corrupted = cards[0].payloadBytes.copyOf()
        corrupted[12] = (corrupted[12].toInt() xor 0x01).toByte()
        assertTrue(NfcShamirCodec.parseShareFrame(corrupted).isFailure)
    }

    @Test
    fun nfcShamirPlainModeRoundTripAndCrossSetRejection() {
        val syncKey = "ZT-NOTE-KEY-9876-5432-10AB"
        val setA = NfcShamirCodec.createShareCards(
            syncKeyChars = syncKey.toCharArray(),
            appScope = NfcShamirCodec.AppScope.NOTES,
            threshold = 2,
            totalShares = 3,
            passphraseChars = null
        )
        val setB = NfcShamirCodec.createShareCards(
            syncKeyChars = syncKey.toCharArray(),
            appScope = NfcShamirCodec.AppScope.NOTES,
            threshold = 2,
            totalShares = 3,
            passphraseChars = null
        )

        assertTrue(setA[0].estimatedNdefBytes <= NfcShamirCodec.NTAG213_MAX_NDEF_BYTES)
        val parsedA = setA.map { NfcShamirCodec.parseShareFrame(it.payloadBytes).getOrThrow() }
        val parsedB = setB.map { NfcShamirCodec.parseShareFrame(it.payloadBytes).getOrThrow() }

        // 混拼不同批次分片必须拦截
        val mixed = NfcShamirCodec.reconstructSyncKey(
            collectedShares = listOf(parsedA[0], parsedB[1]),
            expectedScope = NfcShamirCodec.AppScope.NOTES
        )
        assertTrue(mixed is NfcShamirCodec.ReconstructResult.Failure)

        // 同批次任意两张直接免口令还原
        val ok = NfcShamirCodec.reconstructSyncKey(
            collectedShares = listOf(parsedA[1], parsedA[2]),
            expectedScope = NfcShamirCodec.AppScope.NOTES
        ) as NfcShamirCodec.ReconstructResult.Success
        try {
            assertEquals(syncKey, String(ok.syncKeyChars))
        } finally {
            Arrays.fill(ok.syncKeyChars, '\u0000')
        }
    }

    @Test
    fun shareCardRejectsInvalidThresholdsAndDuplicateScans() {
        val scope = NfcShamirCodec.AppScope.values().first()
        val chars = SyncKeyStore.generateRandomSyncKeyChars()
        try {
            for (k in listOf(0, 3)) {
                assertThrows(IllegalArgumentException::class.java) {
                    NfcShamirCodec.createShareCards(chars, scope, k, 2)
                }
            }
            val cards = NfcShamirCodec.createShareCards(chars, scope, 2, 2)
            try {
                val card = cards.first()
                assertTrue(card.estimatedNdefBytes <= 137)
                val scan = NfcShamirCodec.parseShareFrame(card.payloadBytes).getOrThrow()
                try {
                    assertTrue(NfcShamirCodec.reconstructSyncKey(listOf(scan, scan), scope)
                        is NfcShamirCodec.ReconstructResult.Failure)
                } finally {
                    scan.wipe()
                }
                assertTrue(NfcShamirCodec.parseShareFrame(ByteArray(5)).isFailure)
            } finally {
                cards.forEach { it.wipe() }
            }
        } finally {
            chars.fill(0.toChar())
        }
    }
}
