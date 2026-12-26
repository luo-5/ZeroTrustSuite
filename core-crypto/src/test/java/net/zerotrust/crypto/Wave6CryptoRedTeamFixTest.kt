package net.zerotrust.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotSame
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.security.GeneralSecurityException
import java.security.SecureRandom
import java.util.Arrays
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher

/**
 * Wave 6 红队审计 (:core-crypto) P1/P2/P3 修复专项单元测试。
 */
class Wave6CryptoRedTeamFixTest {

    // --- 1. SyncKeyStore: 解密异常严禁静默覆盖 + CharArray 直接生成 ---

    private class FakeSyncKeyBacking(
        initialEncrypted: String? = null,
        initialLegacyPlain: String? = null,
        initialMigratedFlag: Boolean = false,
        var decryptBehavior: (String, ByteArray, Boolean) -> Pair<ByteArray, Boolean> = { _, _, _ ->
            throw AEADBadTagException("simulated tamper")
        }
    ) : SyncKeyStore.Backing {
        val strings = mutableMapOf<String, String>()
        val booleans = mutableMapOf<String, Boolean>()
        var saveCount = 0

        init {
            if (initialEncrypted != null) strings["enc_key"] = initialEncrypted
            if (initialLegacyPlain != null) strings["plain_key"] = initialLegacyPlain
            booleans["enc_key_migrated_to_v2"] = initialMigratedFlag
        }

        override fun getString(key: String): String? = strings[key]
        override fun getBoolean(key: String, defaultValue: Boolean): Boolean = booleans[key] ?: defaultValue
        override fun contains(key: String): Boolean = strings.containsKey(key) || booleans.containsKey(key)

        override fun saveEncryptedV2(
            encryptedPrefKey: String,
            encBase64: String,
            legacyPlainPrefKey: String,
            migratedFlagKey: String
        ): Boolean {
            saveCount++
            strings[encryptedPrefKey] = encBase64
            booleans[migratedFlagKey] = true
            strings.remove(legacyPlainPrefKey)
            return true
        }

        override fun markMigratedAndRemoveLegacy(legacyPlainPrefKey: String, migratedFlagKey: String) {
            booleans[migratedFlagKey] = true
            strings.remove(legacyPlainPrefKey)
        }

        override fun decryptMigrating(
            base64Text: String,
            purposeAad: ByteArray,
            allowLegacyV1Fallback: Boolean
        ): Pair<ByteArray, Boolean> = decryptBehavior(base64Text, purposeAad, allowLegacyV1Fallback)

        override fun encryptV2(plainBytes: ByteArray, purposeAad: ByteArray): String =
            "ENC_V2:${String(plainBytes, Charsets.UTF_8)}"

        override fun getKeySecurityLevel(): HardwareKeyStoreManager.SecurityLevel =
            HardwareKeyStoreManager.SecurityLevel.TEE
    }

    @Test
    fun syncKeyStore_neverOverwritesExistingEncryptedKeyOnDecryptionErrorOrLockedDevice() {
        val originalCipher = "ORIGINAL_VALID_KEYSTORE_BLOB"
        val backing = FakeSyncKeyBacking(initialEncrypted = originalCipher)
        val store = SyncKeyStore(backing, "enc_key", "plain_key", "AAD".toByteArray())

        // AEADBadTagException / TEE 故障 -> 抛出 SyncKeyUnavailableException 且绝不覆盖原密文
        val err = assertThrows(SyncKeyUnavailableException::class.java) {
            store.getOrCreateKeyChars()
        }
        assertFalse(err.isDeviceLocked)
        assertEquals(0, backing.saveCount)
        assertEquals(originalCipher, backing.strings["enc_key"])

        // 模拟锁屏 UserNotAuthenticatedException（使用纯 JVM 异常避免 android.jar Stub!）-> 标记 isDeviceLocked=true 且绝不覆盖
        class UserNotAuthenticatedException(msg: String) : GeneralSecurityException(msg)
        backing.decryptBehavior = { _, _, _ ->
            throw UserNotAuthenticatedException("device locked")
        }
        val lockedErr = assertThrows(SyncKeyUnavailableException::class.java) {
            store.getOrCreateKeyChars()
        }
        assertTrue(lockedErr.isDeviceLocked)
        assertEquals(0, backing.saveCount)
        assertEquals(originalCipher, backing.strings["enc_key"])

        // 当且仅当 enc_key 与 plain_key 均不存在时，才生成新随机密钥
        val emptyBacking = FakeSyncKeyBacking()
        val freshStore = SyncKeyStore(emptyBacking, "enc_key", "plain_key", "AAD".toByteArray())
        val generated = freshStore.getOrCreateKeyChars()
        try {
            assertEquals(32, generated.size)
            assertTrue(String(generated).matches(Regex("^ZT-[A-Z2-7]{4}(-[A-Z2-7]{4}){5}$")))
            assertEquals(SyncKeyStore.KeyStrength.CRYPTO_GRADE, SyncKeyStore.assessKeyEntropy(generated))
            assertEquals(1, emptyBacking.saveCount)
            assertTrue(emptyBacking.booleans["enc_key_migrated_to_v2"] == true)
        } finally {
            Arrays.fill(generated, '\u0000')
        }
    }

    // --- 2. PinAttemptLimiter: 原子提交 + 消除重启后幽灵二次锁定 + BOOT_COUNT ---

    private class RecordingAttemptStorage : PinAttemptLimiter.AttemptStorage {
        private val ints = HashMap<String, Int>()
        private val longs = HashMap<String, Long>()
        var atomicFailureCommits = 0
        var atomicAnchorCommits = 0

        override fun getInt(key: String, defaultValue: Int): Int = ints[key] ?: defaultValue
        override fun getLong(key: String, defaultValue: Long): Long = longs[key] ?: defaultValue
        override fun putInt(key: String, value: Int) { ints[key] = value }
        override fun putLong(key: String, value: Long) { longs[key] = value }
        override fun clear() { ints.clear(); longs.clear() }

        override fun putFailureState(
            failCount: Int,
            lockoutDurationMs: Long,
            startWallMs: Long,
            startElapsedMs: Long,
            bootCount: Int
        ) {
            atomicFailureCommits++
            super.putFailureState(failCount, lockoutDurationMs, startWallMs, startElapsedMs, bootCount)
        }

        override fun putLockoutAnchor(
            lockoutDurationMs: Long,
            startWallMs: Long,
            startElapsedMs: Long,
            bootCount: Int
        ) {
            atomicAnchorCommits++
            super.putLockoutAnchor(lockoutDurationMs, startWallMs, startElapsedMs, bootCount)
        }
    }

    @Test
    fun pinAttemptLimiter_atomicCommitAndNoPhantomRelockoutAfterReboot() {
        var wallMs = 1_700_000_000_000L
        var elapsedMs = 500_000L
        var bootCount = 10
        val storage = RecordingAttemptStorage()
        val limiter = PinAttemptLimiter(
            storage = storage,
            wallClockMs = { wallMs },
            elapsedClockMs = { elapsedMs },
            bootCountProvider = { bootCount }
        )

        repeat(5) { limiter.recordFailure() }
        assertEquals("每次失败必须单次原子提交全部状态字段", 5, storage.atomicFailureCommits)
        assertEquals(30_000L, limiter.getRemainingLockoutMs())

        // 设备重启 (elapsedMs 归零为 1000 < 500_000) 且关机期间墙钟已超过 30s 冷却期
        bootCount = 11
        elapsedMs = 1_000L
        wallMs += 40_000L
        assertEquals("重启后冷却已到期应立即返回 0", 0L, limiter.getRemainingLockoutMs())
        assertEquals(
            "Case B remaining==0 必须清零 KEY_LOCKOUT_DURATION_MS",
            0L,
            storage.getLong(PinAttemptLimiter.KEY_LOCKOUT_DURATION_MS, -1L)
        )

        // 关键回归验证：当新开机周期 uptime 追上并超过旧 startElapsedMs (500_000) 时，绝不触发幽灵二次锁定！
        elapsedMs = 500_001L
        assertEquals("绝不应出现幽灵二次锁定", 0L, limiter.getRemainingLockoutMs())
        assertFalse(limiter.isLockedOut())

        // BOOT_COUNT 变更检测：即使重启后 uptime 已大于旧 startElapsedMs 且墙钟被回拨，仍能准确检测跨重启并有界重锚
        limiter.recordFailure() // attempt 6 -> 30s at elapsed=500_001, boot=11
        bootCount = 12
        elapsedMs = 600_000L // > 500_001，但 bootCount 变了！
        wallMs -= 10_000L    // 回拨墙钟
        assertEquals(30_000L, limiter.getRemainingLockoutMs())
    }

    // --- 3. AeadCipher 拒绝全零 32B 密钥 + SecureBytes 并发关锁安全 + MonotonicAutoLockController ---

    @Test
    fun aeadCipher_rejectsAllZeroKey_andDecryptV2RejectsV1Header() {
        val zeroKey = SecureBytes(ByteArray(32))
        val aad = "AAD_CTX".toByteArray()
        assertThrows(IllegalArgumentException::class.java) {
            AeadCipher.encrypt("secret".toByteArray(), zeroKey)
        }
        assertThrows(IllegalArgumentException::class.java) {
            AeadCipher.encryptV2("secret".toByteArray(), zeroKey, aad)
        }

        val validKey = SecureBytes(ByteArray(32).also { SecureRandom().nextBytes(it) })
        validKey.use { k ->
            val v1 = AeadCipher.encrypt("secret".toByteArray(), k, aad)
            assertThrows(SecurityException::class.java) {
                AeadCipher.decryptV2(v1, k, aad)
            }
            assertThrows(IllegalArgumentException::class.java) {
                AeadCipher.decrypt(v1, zeroKey, aad)
            }
        }
    }

    @Test
    fun secureBytes_concurrentCloseAndUseBytesNeverExposesZeroedBuffer() {
        val pool = Executors.newFixedThreadPool(4)
        try {
            repeat(50) {
                val sb = SecureBytes(ByteArray(32) { 0x5A })
                val startLatch = CountDownLatch(1)
                val sawCorruptZero = AtomicBoolean(false)
                val f1 = pool.submit {
                    startLatch.await()
                    try {
                        sb.useBytes { raw ->
                            if (raw.any { it != 0x5A.toByte() }) sawCorruptZero.set(true)
                        }
                    } catch (_: IllegalStateException) {
                    }
                }
                val f2 = pool.submit {
                    startLatch.await()
                    sb.close()
                }
                startLatch.countDown()
                f1.get()
                f2.get()
                assertFalse("并发 close 绝不可向 useBytes 暴露已清零或半清零字节", sawCorruptZero.get())
                assertTrue(sb.isDestroyed)
            }
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun monotonicAutoLockController_duplicateOnBackgroundedDoesNotExtendTimeout() {
        var elapsed = 10_000L
        val ctrl = MonotonicAutoLockController(LockTimeoutOption.SECONDS_30) { elapsed }
        ctrl.onBackgrounded()
        elapsed += 20_000L
        ctrl.onBackgrounded() // 重复 onStop 不得覆盖原锚点 10_000L
        elapsed += 15_000L    // 距首次后台已 35s >= 30s
        assertTrue(ctrl.shouldLockOnForeground())
    }

    // --- 4. NFC 安全加固：NTAG I2C 拒判 / Write ACK / Type-2 TLV 回读 / Shamir V2 降级拒判 ---

    @Test
    fun nfcProtectorAndType2Readback_rejectNtagI2cAndParseTlvsAccurately() {
        // NTAG I2C 1K 应答 [00, 04, 04, 05, 02, 01, 13, 03] 绝不能误判为 NTAG216
        val ntagI2c1k = byteArrayOf(0x00, 0x04, 0x04, 0x05, 0x02, 0x01, 0x13, 0x03)
        assertNull(NfcTagHelper.resolveNtag21xLayout(ntagI2c1k))

        // 正品 NTAG213/215/216
        assertEquals("NTAG213", NfcTagHelper.resolveNtag21xLayout(byteArrayOf(0x00, 0x04, 0x04, 0x02, 0x01, 0x00, 0x0F, 0x03))?.chipName)
        assertEquals("NTAG215", NfcTagHelper.resolveNtag21xLayout(byteArrayOf(0x00, 0x04, 0x04, 0x02, 0x01, 0x00, 0x11, 0x03))?.chipName)
        assertEquals("NTAG216", NfcTagHelper.resolveNtag21xLayout(byteArrayOf(0x00, 0x04, 0x04, 0x02, 0x01, 0x00, 0x13, 0x03))?.chipName)

        // Write ACK 验证
        assertTrue(NfcNtag21xProtector.isValidWriteAck(byteArrayOf(0x0A)))
        assertFalse(NfcNtag21xProtector.isValidWriteAck(byteArrayOf(0x00)))
        assertFalse(NfcNtag21xProtector.isValidWriteAck(byteArrayOf(0x0A, 0x00)))
        assertFalse(NfcNtag21xProtector.isValidWriteAck(null))

        // Type-2 TLV 1 字节长度 + 前置 NULL/Lock Control TLV
        val expectedMsg = byteArrayOf(0xD4.toByte(), 0x04, 0x05, 0x7A, 0x74, 0x3A, 0x73, 0x11, 0x22, 0x33, 0x44, 0x55)
        val userMemShort = byteArrayOf(
            0x00, // NULL TLV
            0x01, 0x03, 0xA0.toByte(), 0x0C, 0x34, // Lock Control TLV
            0x03, expectedMsg.size.toByte()
        ) + expectedMsg + byteArrayOf(0xFE.toByte())
        assertArrayEquals(expectedMsg, NfcType2Readback.parseType2NdefTlvMessageBytes(userMemShort))

        // Type-2 TLV 3 字节长度 (0xFF + 16-bit Big-Endian)
        val bigMsg = ByteArray(300) { (it and 0xFF).toByte() }
        val userMemLong = byteArrayOf(0x03, 0xFF.toByte(), 0x01, 0x2C) + bigMsg + byteArrayOf(0xFE.toByte())
        assertArrayEquals(bigMsg, NfcType2Readback.parseType2NdefTlvMessageBytes(userMemLong))

        // 截断的 TLV 必须 fail-closed 返回 null
        assertNull(NfcType2Readback.parseType2NdefTlvMessageBytes(byteArrayOf(0x03, 0x20, 0x01, 0x02)))
    }

    @Test
    fun nfcShamirV2_rejectsDowngradedAeadVersionByte_andWipeableStreamWipes() {
        // 构造 V2 卡并将内层 aeadPayload[0] 强制篡改为 0x01 (V1) 后重新组装合法 Shamir 分片与 CRC32
        val fakeHeader = NfcShamirCodec.ParsedShareHeader(
            setId = 0x12345678,
            appScope = NfcShamirCodec.AppScope.AUTH,
            threshold = 1,
            totalShares = 1,
            shareIndex = 1,
            shareData = byteArrayOf(
                NfcShamirInternal.INNER_MODE_PASSPHRASE
            ) + ByteArray(16) { 0x11 } + byteArrayOf(AeadCipher.CIPHER_VERSION_V1) + ByteArray(40) { 0x22 },
            frameVersion = NfcShamirCodec.FRAME_VERSION_V2
        )
        val res = NfcShamirCodec.reconstructSyncKey(
            collectedShares = listOf(fakeHeader),
            expectedScope = NfcShamirCodec.AppScope.AUTH,
            passphraseChars = "Pass123456".toCharArray(),
            argon2Iterations = 1,
            argon2MemoryKb = 1024,
            argon2Parallelism = 1
        )
        assertTrue(res is NfcShamirCodec.ReconstructResult.Failure)
        assertTrue((res as NfcShamirCodec.ReconstructResult.Failure).reason.contains("降级"))

        // WipeableByteArrayOutputStream 验证
        val wbos = WipeableByteArrayOutputStream()
        wbos.write("SensitiveTotpSecret".toByteArray())
        val out = wbos.toByteArrayAndWipe()
        assertEquals("SensitiveTotpSecret", String(out))
        assertEquals(0, wbos.size())
    }

    // --- 5. AuthBoundKeyManager 非空 AAD + HardwareKeyStoreManager 别名锁 + KeystoreBlobStore 唯一临时文件 ---

    @Test
    fun authBoundKeyManager_requiresNonEmptyAad_andKeystoreBlobStoreAtomicTempAndMarker() {
        val mgr = AuthBoundKeyManager("test_alias")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        assertThrows(IllegalArgumentException::class.java) {
            mgr.wrapSecret(cipher, "secret".toByteArray(), null)
        }
        assertThrows(IllegalArgumentException::class.java) {
            mgr.wrapSecret(cipher, "secret".toByteArray(), ByteArray(0))
        }
        val dummyV2Frame = KeystoreBlobStore.packFrameV2(ByteArray(12) { 1 }, ByteArray(32) { 2 })
        assertThrows(IllegalArgumentException::class.java) {
            mgr.unwrapSecret(cipher, dummyV2Frame, null)
        }

        // HardwareKeyStoreManager 按 alias 映射锁
        assertSame(HardwareKeyStoreManager.lockFor("aliasA"), HardwareKeyStoreManager.lockFor("aliasA"))
        assertNotSame(HardwareKeyStoreManager.lockFor("aliasA"), HardwareKeyStoreManager.lockFor("aliasB"))

        // KeystoreBlobStore 唯一临时文件写入 & migrated_to_v2 标记
        val dir = Files.createTempDirectory("zt_blob_test").toFile()
        try {
            val target = File(dir, "vault.enc")
            val payload = "hello-atomic".toByteArray()
            KeystoreBlobStore.writeAtomicRawBytes(target, payload)
            assertArrayEquals(payload, target.readBytes())
            assertTrue("写入后不应残留 .tmp 临时文件", dir.listFiles()?.none { it.name.endsWith(".tmp") } == true)

            assertFalse(KeystoreBlobStore.isMigratedToV2(target))
            KeystoreBlobStore.markMigratedToV2(target)
            assertTrue(KeystoreBlobStore.isMigratedToV2(target))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun unsavedKeyIsNeverReportedAsCreatedOrRotated() {
        val backend = object : SyncKeyStore.Backing by FakeSyncKeyBacking() {
            override fun saveEncryptedV2(
                encryptedPrefKey: String,
                encBase64: String,
                legacyPlainPrefKey: String,
                migratedFlagKey: String
            ) = false
        }
        val store = SyncKeyStore(backend, "enc_key", "plain_key", "test".toByteArray())
        for (operation in listOf(store::getOrCreateKeyChars, store::rotateRandomKeyChars)) {
            val error = runCatching { operation() }.exceptionOrNull()
            assertTrue(error is SyncKeyUnavailableException)
        }
    }

    @Test
    fun concurrentFirstUseCreatesOneKeyAcrossStores() {
        val backing = FakeSyncKeyBacking { text, _, _ -> text.removePrefix("ENC_V2:").toByteArray() to false }
        val pool = Executors.newFixedThreadPool(8)
        val start = CountDownLatch(1)
        try {
            val keys = List(8) {
                pool.submit<String> {
                    val store = SyncKeyStore(backing, "enc_key", "plain_key", "AAD".toByteArray())
                    start.await()
                    store.getOrCreateKey()
                }
            }
            start.countDown()
            assertEquals(1, keys.map { it.get() }.distinct().size)
            assertEquals(1, backing.saveCount)
        } finally {
            pool.shutdownNow()
        }
    }
}
