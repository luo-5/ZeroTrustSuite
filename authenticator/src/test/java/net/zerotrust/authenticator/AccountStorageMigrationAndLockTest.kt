package net.zerotrust.authenticator

import kotlinx.coroutines.runBlocking
import net.zerotrust.crypto.KeystoreBlobStore
import net.zerotrust.crypto.VaultCorruptException
import org.json.JSONArray
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class AccountStorageMigrationAndLockTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private class FakeAesGcmVaultBackend(
        private val v1KeyBytes: ByteArray = ByteArray(32) { 0x11 },
        private val v2KeyBytes: ByteArray = ByteArray(32) { 0x22 }
    ) : AccountStorage.VaultCipherBackend {
        private val rng = SecureRandom()

        fun encryptLegacyV1(plainBytes: ByteArray): ByteArray {
            val iv = ByteArray(12).also { rng.nextBytes(it) }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(v1KeyBytes, "AES"), GCMParameterSpec(128, iv))
            return KeystoreBlobStore.packFrame(iv, cipher.doFinal(plainBytes))
        }

        override fun readMigrating(file: File, purposeAad: ByteArray): Pair<ByteArray, Boolean> {
            val raw = file.readBytes()
            return try {
                if (KeystoreBlobStore.isV2Frame(raw)) {
                    decryptBytesV2(raw, purposeAad) to false
                } else {
                    val (iv, ct) = KeystoreBlobStore.unpackFrame(raw)
                    val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                    cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(v1KeyBytes, "AES"), GCMParameterSpec(128, iv))
                    cipher.doFinal(ct) to true
                }
            } catch (e: Exception) {
                val backup = KeystoreBlobStore.isolateCorruptFile(file)
                throw VaultCorruptException("corrupt", backup, e)
            }
        }

        override fun writeV2(file: File, plainBytes: ByteArray, purposeAad: ByteArray) {
            KeystoreBlobStore.writeAtomicRawBytes(file, encryptBytesV2(plainBytes, purposeAad))
        }

        override fun encryptBytesV2(plainBytes: ByteArray, purposeAad: ByteArray): ByteArray {
            val iv = ByteArray(12).also { rng.nextBytes(it) }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(v2KeyBytes, "AES"), GCMParameterSpec(128, iv))
            cipher.updateAAD(purposeAad)
            return KeystoreBlobStore.packFrameV2(iv, cipher.doFinal(plainBytes))
        }

        override fun decryptBytesV2(framedBytes: ByteArray, purposeAad: ByteArray): ByteArray {
            val (iv, ct) = KeystoreBlobStore.unpackFrameV2(framedBytes)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(v2KeyBytes, "AES"), GCMParameterSpec(128, iv))
            cipher.updateAAD(purposeAad)
            return cipher.doFinal(ct)
        }
    }

    private fun createPrefs(): AuthSecurityPreferences = AuthSecurityPreferences(
        securityBackend = InMemoryKeyValueBackend(),
        metaBackend = InMemoryKeyValueBackend()
    )

    @Test
    fun v1VaultFrame_migratesTransparentlyToV2_andSupportsBakFallback() = runBlocking {
        val dir = tempFolder.newFolder("vault_v1_mig")
        val backend = FakeAesGcmVaultBackend()
        val acc = TotpAccount(id = "v1-1", name = "alice", issuer = "GitHub", secretKey = "JBSWY3DPEHPK3PXP")
        val v1Plain = JSONArray().put(acc.toJson()).toString().toByteArray(Charsets.UTF_8)

        val encFile = File(dir, AccountStorage.VAULT_FILE_NAME)
        encFile.writeBytes(backend.encryptLegacyV1(v1Plain))
        assertFalse(KeystoreBlobStore.isV2Frame(encFile.readBytes()))

        val storage = AccountStorage(
            filesDir = dir,
            cipherBackend = backend,
            securityPrefs = createPrefs(),
            initiallyLocked = false
        )
        val loaded = storage.loadAccounts()
        assertEquals(1, loaded.size)
        assertEquals("GitHub", loaded[0].issuer)
        assertTrue("读取 V1 后应自动原地升级为 V2 帧", KeystoreBlobStore.isV2Frame(encFile.readBytes()))

        // .enc.bak fallback test when accounts_vault.enc does not exist
        val bakDir = tempFolder.newFolder("vault_bak")
        File(bakDir, AccountStorage.LEGACY_VAULT_BAK_NAME).writeBytes(backend.encryptLegacyV1(v1Plain))
        val bakStorage = AccountStorage(bakDir, backend, createPrefs(), initiallyLocked = false)
        val bakLoaded = bakStorage.loadAccounts()
        assertEquals(1, bakLoaded.size)
        assertTrue(KeystoreBlobStore.isV2Frame(File(bakDir, AccountStorage.VAULT_FILE_NAME).readBytes()))
    }

    @Test
    fun deferredDecryption_andLockVault_evictsMemoryAndClearsTotpCache() = runBlocking {
        val dir = tempFolder.newFolder("vault_deferred")
        val backend = FakeAesGcmVaultBackend()
        val acc = TotpAccount(id = "lock-1", name = "bob", issuer = "AWS", secretKey = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
        val plain = JSONArray().put(acc.toJson()).toString().toByteArray(Charsets.UTF_8)
        backend.writeV2(File(dir, AccountStorage.VAULT_FILE_NAME), plain, AccountStorage.VAULT_PURPOSE_AAD)

        val storage = AccountStorage(
            filesDir = dir,
            cipherBackend = backend,
            securityPrefs = createPrefs(),
            initiallyLocked = true
        )

        // 未解锁前严禁解密进内存
        assertTrue(storage.isLocked())
        assertTrue(storage.loadAccounts().isEmpty())
        assertFalse(storage.debugHasInMemoryAccounts())

        // 解锁后按需解密并计算验证码
        val unlocked = storage.unlockAndLoadAccounts()
        assertFalse(storage.isLocked())
        assertEquals(1, unlocked.size)
        assertTrue(storage.debugHasInMemoryAccounts())

        val otp = TotpGenerator.generateForAccount(unlocked[0], 59L)
        assertEquals("287082", otp)
        assertTrue(TotpGenerator.debugCachedSecretCount() > 0)
        assertTrue(TotpGenerator.debugCurrentThreadMacCount() > 0)

        // 上锁立即抹除内存账号缓存与 TotpGenerator 密钥/Mac 状态
        storage.lockVault()
        assertTrue(storage.isLocked())
        assertFalse(storage.debugHasInMemoryAccounts())
        assertEquals(0, TotpGenerator.debugCachedSecretCount())
        assertEquals(0, TotpGenerator.debugCurrentThreadMacCount())
    }

    @Test
    fun preOpSnapshot_savesAndRestores_andCorruptFileIsolatesWithoutOverwrite() = runBlocking {
        val dir = tempFolder.newFolder("vault_snapshot")
        val backend = FakeAesGcmVaultBackend()
        val storage = AccountStorage(dir, backend, createPrefs(), initiallyLocked = false)

        val a1 = TotpAccount(id = "a1", name = "u1", issuer = "Svc1", secretKey = "JBSWY3DPEHPK3PXP")
        val a2 = TotpAccount(id = "a2", name = "u2", issuer = "Svc2", secretKey = "KRSXG5CTMVRXEZLU")
        storage.saveAccounts(listOf(a1))

        val mergeRes = storage.applyResolvedMerge(
            toAdd = listOf(a2),
            toUpdate = emptyList(),
            toRestore = emptyList()
        )
        assertEquals(1, mergeRes.addedCount)
        assertEquals(2, storage.loadAccounts().size)
        assertTrue(storage.hasPreOpSnapshot())

        val restoredCount = storage.restorePreOpSnapshot().getOrThrow()
        assertEquals(1, restoredCount)
        assertEquals(1, storage.loadAccounts().size)
        assertEquals("Svc1", storage.loadAccounts()[0].issuer)

        // Corrupt vault file must isolate .corrupt.<ts> and refuse empty overwrite
        val storageFile = File(dir, AccountStorage.VAULT_FILE_NAME)
        storageFile.writeBytes(byteArrayOf(0x5A, 0x54, 0x4B, 0x02, 12) + ByteArray(40) { 0x7E })
        val freshStorage = AccountStorage(dir, backend, createPrefs(), initiallyLocked = false)
        assertTrue(freshStorage.loadAccounts().isEmpty())
        assertNotNull(freshStorage.getLastVaultError())
        val corruptBackup = dir.listFiles { _, name -> name.startsWith("${AccountStorage.VAULT_FILE_NAME}.corrupt.") }
        assertTrue(!corruptBackup.isNullOrEmpty())

        freshStorage.saveAccounts(emptyList())
        assertTrue("损坏未重置前绝不能覆盖原文件", storageFile.length() > 0L)
    }

    @Test
    fun securityException_neverIsolatesHealthyVault_andStrongBiometricForcesLock() = runBlocking {
        val dir = tempFolder.newFolder("vault_sec_ex")
        val prefs = createPrefs()
        prefs.setStrongBiometricEnabled(true, byteArrayOf(1, 2, 3, 4))
        prefs.setStartupLockEnabled(false)
        assertTrue("强生物识别启用后 shouldStartLocked 概念语义不可被关闭", prefs.isStrongBiometricEnabled())

        val throwingBackend = object : AccountStorage.VaultCipherBackend {
            override fun readMigrating(file: File, purposeAad: ByteArray): Pair<ByteArray, Boolean> {
                throw SecurityException("User not authenticated")
            }
            override fun writeV2(file: File, plainBytes: ByteArray, purposeAad: ByteArray) {
                throw SecurityException("Locked")
            }
            override fun encryptBytesV2(plainBytes: ByteArray, purposeAad: ByteArray): ByteArray = ByteArray(0)
            override fun decryptBytesV2(framedBytes: ByteArray, purposeAad: ByteArray): ByteArray = ByteArray(0)
        }

        val vaultFile = File(dir, AccountStorage.VAULT_FILE_NAME)
        val originalPayload = byteArrayOf(0x5A, 0x54, 0x4B, 0x02, 12) + ByteArray(32) { 0x42 }
        vaultFile.writeBytes(originalPayload)

        val storage = AccountStorage(
            filesDir = dir,
            cipherBackend = throwingBackend,
            securityPrefs = prefs,
            initiallyLocked = false
        )
        assertTrue(storage.loadAccounts().isEmpty())
        assertTrue(storage.isLocked())
        assertTrue("健康密文文件不得因 SecurityException 被隔离", vaultFile.exists())
        val corruptFiles = dir.listFiles { _, name -> name.contains(".corrupt.") }
        assertTrue(corruptFiles.isNullOrEmpty())
    }
}
