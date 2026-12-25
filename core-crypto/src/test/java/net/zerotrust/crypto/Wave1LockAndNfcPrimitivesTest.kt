package net.zerotrust.crypto

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.util.Arrays
import java.util.zip.CRC32

/**
 * Wave 1 (:core-crypto v3.0) lock/throttling, NFC Shamir V2, and tamper/clipboard/NTAG helper tests.
 */
class Wave1LockAndNfcPrimitivesTest {

    // --- 6. PinAttemptLimiter backoff thresholds & anti-clock-manipulation ---

    private class InMemoryAttemptStorage : PinAttemptLimiter.AttemptStorage {
        private val ints = HashMap<String, Int>()
        private val longs = HashMap<String, Long>()
        override fun getInt(key: String, defaultValue: Int): Int = ints[key] ?: defaultValue
        override fun getLong(key: String, defaultValue: Long): Long = longs[key] ?: defaultValue
        override fun putInt(key: String, value: Int) { ints[key] = value }
        override fun putLong(key: String, value: Long) { longs[key] = value }
        override fun clear() { ints.clear(); longs.clear() }
    }

    @Test
    fun pinAttemptLimiter_backoffThresholdsAndClockManipulationResistance() {
        var wallMs = 1_700_000_000_000L
        var elapsedMs = 100_000L
        val storage = InMemoryAttemptStorage()
        val limiter = PinAttemptLimiter(
            storage = storage,
            wallClockMs = { wallMs },
            elapsedClockMs = { elapsedMs }
        )

        // Failures 1..4 -> 0s lockout
        for (attempt in 1..4) {
            val st = limiter.recordFailure()
            assertEquals(attempt, st.failedAttempts)
            assertFalse(st.isLockedOut)
            assertEquals(0L, st.remainingLockoutMs)
        }

        // Failure 5 -> 30s lockout
        val st5 = limiter.recordFailure()
        assertEquals(5, st5.failedAttempts)
        assertTrue(st5.isLockedOut)
        assertEquals(30_000L, st5.remainingLockoutMs)

        // Attack 1: Jump wall clock FORWARD +2 hours while only 5s elapsed monotonically -> CANNOT bypass!
        wallMs += 7_200_000L
        elapsedMs += 5_000L
        assertEquals(25_000L, limiter.getRemainingLockoutMs())
        assertTrue(limiter.isLockedOut())

        // Attack 2: Roll wall clock BACKWARD -5 hours in same boot -> stays bounded by monotonic remaining (25s)
        wallMs -= 18_000_000L
        assertEquals(25_000L, limiter.getRemainingLockoutMs())

        // After remaining 25s elapses monotonically, lockout expires cleanly
        elapsedMs += 25_000L
        assertEquals(0L, limiter.getRemainingLockoutMs())
        assertFalse(limiter.isLockedOut())

        // Failures 6..7 -> 30s, 8..9 -> 300s, 10+ -> 1800s
        assertEquals(30_000L, limiter.recordFailure().remainingLockoutMs) // 6
        assertEquals(30_000L, limiter.recordFailure().remainingLockoutMs) // 7
        assertEquals(300_000L, limiter.recordFailure().remainingLockoutMs) // 8
        assertEquals(300_000L, limiter.recordFailure().remainingLockoutMs) // 9
        val st10 = limiter.recordFailure() // 10
        assertEquals(1_800_000L, st10.remainingLockoutMs)

        // Attack 3: Device reboot (elapsedMs resets to 2_000 < startElapsedMs) + wall clock rolled BACKWARD -1 day
        elapsedMs = 2_000L
        wallMs -= 86_400_000L
        val afterRebootRollback = limiter.getRemainingLockoutMs()
        assertEquals("Reboot + rollback must stay locked and bounded by lockoutDurationMs", 1_800_000L, afterRebootRollback)

        // Advancing 1800s monotonically after re-anchor unlocks cleanly (no permanent lockout)
        elapsedMs += 1_800_000L
        wallMs += 1_800_000L
        assertEquals(0L, limiter.getRemainingLockoutMs())

        // recordSuccess resets all state
        limiter.recordSuccess()
        assertEquals(0, limiter.getFailedAttempts())
        assertFalse(limiter.isLockedOut())
    }

    // --- 7. MonotonicAutoLockController ---

    @Test
    fun monotonicAutoLockController_handlesTimeoutsAndConfigChanges() {
        var elapsedMs = 50_000L
        val controller = MonotonicAutoLockController(
            initialTimeout = LockTimeoutOption.SECONDS_30,
            elapsedClockMs = { elapsedMs }
        )

        // Config change (screen rotation) must NOT trigger background lock
        controller.onBackgrounded(isChangingConfigurations = true)
        assertFalse(controller.isBackgrounded())
        elapsedMs += 120_000L
        assertFalse(controller.shouldLockOnForeground())

        // Normal background < 30s -> stays unlocked
        controller.onBackgrounded(isChangingConfigurations = false)
        assertTrue(controller.isBackgrounded())
        elapsedMs += 29_999L
        assertFalse(controller.shouldLockOnForeground())

        // Normal background >= 30s -> triggers lock
        controller.onBackgrounded()
        elapsedMs += 30_000L
        assertTrue(controller.shouldLockOnForeground())
        // Subsequent call without re-backgrounding -> false
        assertFalse(controller.shouldLockOnForeground())

        // IMMEDIATE locks even at 0ms elapsed
        controller.timeoutOption = LockTimeoutOption.IMMEDIATE
        controller.onBackgrounded()
        assertTrue(controller.shouldLockOnForeground())

        // fromTimeoutMs lookup
        assertEquals(LockTimeoutOption.MINUTES_5, LockTimeoutOption.fromTimeoutMs(300_000L))
        assertEquals(LockTimeoutOption.MINUTE_1, LockTimeoutOption.fromTimeoutMs(999_999L))
    }

    // --- 8. NfcShamirCodec V2 AAD tampering rejection & 1-of-1 passwordless block ---

    @Test
    fun nfcShamirCodec_blocks1of1PasswordlessAndRejectsV2HeaderTampering() {
        val syncKey120Bit = SyncKeyStore.generateRandomSyncKey()
        val pass = "StrongNfcPass!2026"

        // 1-of-1 without passphrase MUST throw IllegalArgumentException
        val errNull = assertThrows(IllegalArgumentException::class.java) {
            NfcShamirCodec.createShareCards(
                syncKeyChars = syncKey120Bit.toCharArray(),
                appScope = NfcShamirCodec.AppScope.AUTH,
                threshold = 1,
                totalShares = 1,
                passphraseChars = null
            )
        }
        assertEquals("单卡备份必须设置恢复口令，严禁明文裸写同步密钥", errNull.message)

        val errEmpty = assertThrows(IllegalArgumentException::class.java) {
            NfcShamirCodec.createShareCards(
                syncKeyChars = syncKey120Bit.toCharArray(),
                appScope = NfcShamirCodec.AppScope.NOTES,
                threshold = 1,
                totalShares = 1,
                passphraseChars = CharArray(0)
            )
        }
        assertEquals("单卡备份必须设置恢复口令，严禁明文裸写同步密钥", errEmpty.message)

        // 2-of-3 V2 passphrase cards with 120-bit 32B sync key fit NTAG213 (<= 137B)
        val cards = NfcShamirCodec.createShareCards(
            syncKeyChars = syncKey120Bit.toCharArray(),
            appScope = NfcShamirCodec.AppScope.AUTH,
            threshold = 2,
            totalShares = 3,
            passphraseChars = pass.toCharArray(),
            argon2Iterations = 1,
            argon2MemoryKb = 1024,
            argon2Parallelism = 1
        )
        assertEquals(3, cards.size)
        for (card in cards) {
            assertEquals(NfcShamirCodec.FRAME_VERSION_V2, card.frameVersion)
            assertEquals(NfcShamirCodec.FRAME_VERSION_V2, card.payloadBytes[2])
            assertTrue(
                "120-bit V2 card must fit NTAG213 (<= 137B), got ${card.estimatedNdefBytes}B",
                card.estimatedNdefBytes <= NfcShamirCodec.NTAG213_MAX_NDEF_BYTES
            )
        }

        // Valid reconstruction works
        val parsed = cards.map { NfcShamirCodec.parseShareFrame(it.payloadBytes).getOrThrow() }
        val ok = NfcShamirCodec.reconstructSyncKey(
            collectedShares = listOf(parsed[0], parsed[2]),
            expectedScope = NfcShamirCodec.AppScope.AUTH,
            passphraseChars = pass.toCharArray(),
            argon2Iterations = 1,
            argon2MemoryKb = 1024,
            argon2Parallelism = 1
        )
        assertTrue(ok is NfcShamirCodec.ReconstructResult.Success)
        val recovered = (ok as NfcShamirCodec.ReconstructResult.Success).syncKeyChars
        try {
            assertEquals(syncKey120Bit, String(recovered))
        } finally {
            Arrays.fill(recovered, '\u0000')
        }

        // Tamper with header setId on ALL shares AND recompute valid CRC32 -> V2 AAD MUST reject!
        val tamperedShares = listOf(cards[0], cards[2]).map { card ->
            val raw = card.payloadBytes.copyOf()
            // Flip a bit in setId (bytes 4..7)
            raw[4] = (raw[4].toInt() xor 0xFF).toByte()
            // Recompute valid CRC32 over body so parseShareFrame succeeds
            val bodyLen = raw.size - 4
            val crc = CRC32().apply { update(raw, 0, bodyLen) }.value.toInt()
            ByteBuffer.wrap(raw, bodyLen, 4).putInt(crc)
            NfcShamirCodec.parseShareFrame(raw).getOrThrow()
        }

        val tamperedResult = NfcShamirCodec.reconstructSyncKey(
            collectedShares = tamperedShares,
            expectedScope = NfcShamirCodec.AppScope.AUTH,
            passphraseChars = pass.toCharArray(),
            argon2Iterations = 1,
            argon2MemoryKb = 1024,
            argon2Parallelism = 1
        )
        assertTrue(
            "Header setId tampering with recomputed CRC32 must be rejected by V2 AEAD AAD",
            tamperedResult is NfcShamirCodec.ReconstructResult.Failure
        )
    }

    // --- 9. Pure-JVM helpers: RootAndTamperDetector, SecureClipboard, NfcTagHelper ---

    @Test
    fun pureJvmHelpers_tamperParsingClipboardSaltedHashAndNtagPageSafety() {
        // TracerPid parsing
        assertEquals(0, RootAndTamperDetector.parseTracerPid("Name:\tapp\nTracerPid:\t0\nUid:\t1000\n"))
        assertEquals(4217, RootAndTamperDetector.parseTracerPid("Name:\tapp\nTracerPid:\t4217\nUid:\t1000\n"))

        // /proc/self/maps instrumentation scan
        val cleanMaps = "7f800000-7f810000 r-xp 00000000 /system/lib64/libc.so"
        assertTrue(RootAndTamperDetector.scanMapsForInstrumentation(cleanMaps).isEmpty())
        val hookedMaps = "7f800000-7f810000 r-xp 00000000 /data/local/tmp/frida-agent-64.so\n" +
            "7f900000-7f910000 r-xp 00000000 /data/adb/lspd/lsposed.dex"
        val hits = RootAndTamperDetector.scanMapsForInstrumentation(hookedMaps)
        assertTrue("frida" in hits)
        assertTrue("lsposed" in hits)

        // SecureClipboard salted digest matches exact text and rejects different text
        val digest = SecureClipboard.computeSaltedSha256("987654")
        assertEquals(32, digest.size)
        assertTrue(SecureClipboard.matchesSaltedDigest("987654", digest))
        assertFalse(SecureClipboard.matchesSaltedDigest("987655", digest))

        // NTAG21x layout & lock/OTP/CC page guard
        val ntag213Ver = byteArrayOf(0x00, 0x04, 0x04, 0x02, 0x01, 0x00, 0x0F, 0x03)
        val layout213 = NfcTagHelper.resolveNtag21xLayout(ntag213Ver)
        assertNotNull(layout213)
        assertEquals("NTAG213", layout213!!.chipName)
        assertFalse(NfcTagHelper.isSafeConfigPage(0x00, layout213))
        assertFalse(NfcTagHelper.isSafeConfigPage(0x02, layout213)) // LOCK0/LOCK1
        assertFalse(NfcTagHelper.isSafeConfigPage(0x03, layout213)) // CC/OTP
        assertFalse(NfcTagHelper.isSafeConfigPage(0x28, layout213)) // Dynamic Lock
        assertTrue(NfcTagHelper.isSafeConfigPage(0x29, layout213))  // CFG0
        assertTrue(NfcTagHelper.isSafeConfigPage(0x2A, layout213))  // CFG1
        assertTrue(NfcTagHelper.isSafeConfigPage(0x2B, layout213))  // PWD
        assertTrue(NfcTagHelper.isSafeConfigPage(0x2C, layout213))  // PACK

        val unknownVer = byteArrayOf(0x00, 0x04, 0x04, 0x02, 0x01, 0x00, 0x99.toByte(), 0x03)
        assertNull(NfcTagHelper.resolveNtag21xLayout(unknownVer))
    }
}
