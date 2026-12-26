package net.zerotrust.notes

import android.content.SharedPreferences
import kotlinx.coroutines.runBlocking
import net.zerotrust.crypto.AeadCipher
import net.zerotrust.crypto.Argon2Kdf
import net.zerotrust.crypto.SecureBytes
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.security.SecureRandom
import java.util.Base64

/**
 * 验证 NotesVaultRepository v3.0：
 * 1. V1 `hardware_dek.enc` + 内层 V1 `notes_vault.enc` 平滑升级至 V2（不破坏 V1 兼容）
 * 2. V1 `bio_token.enc` + `vault_meta.json` 迁移至 V2 `hardware_dek.enc`
 * 3. `initiallyLocked = true` 未解锁前延迟解密，与 `lockVault()` 立即清空内存及会话 DEK
 * 4. `savePreOpSnapshot()` / `restorePreOpSnapshot()` 与损坏文件 `.corrupt.` 隔离保护
 */
class NotesVaultMigrationAndLockTest {

    private class FakeVaultCipherBackend : NotesVaultRepository.VaultCipherBackend {
        val v1StoredBlobs = LinkedHashMap<String, ByteArray>()
        val v2StoredBlobs = LinkedHashMap<String, ByteArray>()
        var vaultReadCount = 0

        override fun readVaultMigrating(file: File, purposeAad: ByteArray): Pair<ByteArray, Boolean> {
            if (file.name == NotesVaultRepository.VAULT_FILE_NAME) vaultReadCount++
            val raw = file.readBytes()
            val text = String(raw, Charsets.UTF_8)
            return if (text.startsWith("V2:")) {
                val obj = JSONObject(text.removePrefix("V2:"))
                assertEquals(String(purposeAad, Charsets.UTF_8), obj.getString("aad"))
                Base64.getDecoder().decode(obj.getString("data")) to false
            } else if (text.startsWith("V1:")) {
                val decoded = Base64.getDecoder().decode(text.removePrefix("V1:"))
                decoded to true
            } else {
                raw to false
            }
        }

        override fun writeVaultV2(file: File, plainBytes: ByteArray, purposeAad: ByteArray) {
            val wrapped = JSONObject().apply {
                put("aad", String(purposeAad, Charsets.UTF_8))
                put("data", Base64.getEncoder().encodeToString(plainBytes))
            }.toString()
            file.writeBytes(("V2:$wrapped").toByteArray(Charsets.UTF_8))
            v2StoredBlobs[file.name] = plainBytes.copyOf()
        }

        override fun readBioTokenMigrating(file: File, purposeAad: ByteArray): Pair<ByteArray, Boolean> =
            readVaultMigrating(file, purposeAad)

        override fun writeBioTokenV2(file: File, plainBytes: ByteArray, purposeAad: ByteArray) =
            writeVaultV2(file, plainBytes, purposeAad)
    }

    private class InMemorySharedPreferences : SharedPreferences {
        private val map = LinkedHashMap<String, Any?>()
        override fun getAll(): MutableMap<String, *> = map.toMutableMap()
        override fun getString(key: String?, defValue: String?): String? = (map[key] as? String) ?: defValue
        @Suppress("UNCHECKED_CAST")
        override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? =
            (map[key] as? MutableSet<String>)?.toMutableSet() ?: defValues
        override fun getInt(key: String?, defValue: Int): Int = (map[key] as? Int) ?: defValue
        override fun getLong(key: String?, defValue: Long): Long = (map[key] as? Long) ?: defValue
        override fun getFloat(key: String?, defValue: Float): Float = (map[key] as? Float) ?: defValue
        override fun getBoolean(key: String?, defValue: Boolean): Boolean = (map[key] as? Boolean) ?: defValue
        override fun contains(key: String?): Boolean = map.containsKey(key)
        override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor {
            private val pending = LinkedHashMap<String, Any?>()
            private var clearAll = false
            override fun putString(key: String?, value: String?) = apply { if (key != null) pending[key] = value }
            override fun putStringSet(key: String?, values: MutableSet<String>?) = apply { if (key != null) pending[key] = values?.toMutableSet() }
            override fun putInt(key: String?, value: Int) = apply { if (key != null) pending[key] = value }
            override fun putLong(key: String?, value: Long) = apply { if (key != null) pending[key] = value }
            override fun putFloat(key: String?, value: Float) = apply { if (key != null) pending[key] = value }
            override fun putBoolean(key: String?, value: Boolean) = apply { if (key != null) pending[key] = value }
            override fun remove(key: String?) = apply { if (key != null) pending[key] = null }
            override fun clear() = apply { clearAll = true; pending.clear() }
            override fun commit(): Boolean { apply(); return true }
            override fun apply() {
                if (clearAll) map.clear()
                pending.forEach { (k, v) -> if (v == null) map.remove(k) else map[k] = v }
            }
        }
        override fun registerOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
        override fun unregisterOnSharedPreferenceChangeListener(listener: SharedPreferences.OnSharedPreferenceChangeListener?) {}
    }

    private fun createRepo(
        dir: File,
        backend: FakeVaultCipherBackend = FakeVaultCipherBackend(),
        prefs: NotesPreferences = NotesPreferences(InMemorySharedPreferences()),
        initiallyLocked: Boolean = false
    ): NotesVaultRepository = NotesVaultRepository(
        filesDir = dir,
        cipherBackend = backend,
        preferences = prefs,
        initiallyLocked = initiallyLocked
    )

    @Test
    fun testV1HardwareDekAndInnerVaultAutoMigrateToV2WithoutBreakingV1() = runBlocking {
        val dir = Files.createTempDirectory("zt_notes_v1_v2").toFile()
        try {
            val backend = FakeVaultCipherBackend()
            val dekBytes = ByteArray(32).also { SecureRandom().nextBytes(it) }
            val note = SecureNote(id = "legacy-note-1", title = "V1历史笔记", content = "Legacy Content")
            val jsonBytes = JSONArray().apply { put(note.toJson()) }.toString().toByteArray(Charsets.UTF_8)

            // 构造 V1 hardware_dek.enc 与 V1 内层无 AAD notes_vault.enc
            File(dir, NotesVaultRepository.HARDWARE_DEK_FILE_NAME).writeBytes(
                ("V1:" + Base64.getEncoder().encodeToString(dekBytes)).toByteArray(Charsets.UTF_8)
            )
            val innerV1 = AeadCipher.encrypt(jsonBytes, SecureBytes(dekBytes))
            File(dir, NotesVaultRepository.VAULT_FILE_NAME).writeBytes(
                ("V1:" + Base64.getEncoder().encodeToString(innerV1)).toByteArray(Charsets.UTF_8)
            )

            val repo = createRepo(dir, backend)
            val loaded = repo.loadNotes()
            assertEquals(1, loaded.size)
            assertEquals("V1历史笔记", loaded.first().title)

            // 验证已自动重封装为 V2 硬件存储与 V2 内层带 AAD 格式
            assertTrue(String(File(dir, NotesVaultRepository.HARDWARE_DEK_FILE_NAME).readBytes()).startsWith("V2:"))
            assertTrue(String(File(dir, NotesVaultRepository.VAULT_FILE_NAME).readBytes()).startsWith("V2:"))
            assertTrue(backend.v2StoredBlobs.containsKey(NotesVaultRepository.HARDWARE_DEK_FILE_NAME))
            assertTrue(backend.v2StoredBlobs.containsKey(NotesVaultRepository.VAULT_FILE_NAME))

            // 锁屏后使用新实例重读，验证 V2 正常往返
            repo.lockVault()
            val repoReopened = createRepo(dir, backend)
            val reloaded = repoReopened.loadNotes()
            assertEquals("Legacy Content", reloaded.first().content)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun testLegacyBioTokenMigratesToHardwareDekV2() = runBlocking {
        val dir = Files.createTempDirectory("zt_notes_bio_migr").toFile()
        try {
            val backend = FakeVaultCipherBackend()
            val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
            val pass = "LegacyBioSecret!".toCharArray()
            val derivedDek = Argon2Kdf.deriveKey(pass, salt)
            File(dir, NotesVaultRepository.VAULT_META_FILE_NAME).writeText(
                JSONObject().put("salt", Base64.getEncoder().encodeToString(salt)).toString()
            )
            File(dir, NotesVaultRepository.BIO_TOKEN_FILE_NAME).writeBytes(
                ("V1:" + Base64.getEncoder().encodeToString(String(pass).toByteArray(Charsets.UTF_8))).toByteArray(Charsets.UTF_8)
            )
            val note = SecureNote(id = "bio-migrated-1", title = "历史指纹库", content = "Migrated Bio Content")
            val jsonBytes = JSONArray().apply { put(note.toJson()) }.toString().toByteArray(Charsets.UTF_8)
            val innerV1 = AeadCipher.encrypt(jsonBytes, derivedDek)
            File(dir, NotesVaultRepository.VAULT_FILE_NAME).writeBytes(
                ("V1:" + Base64.getEncoder().encodeToString(innerV1)).toByteArray(Charsets.UTF_8)
            )
            derivedDek.close()

            val repo = createRepo(dir, backend)
            val loaded = repo.loadNotes()
            assertEquals(1, loaded.size)
            assertEquals("历史指纹库", loaded.first().title)
            assertTrue(File(dir, NotesVaultRepository.HARDWARE_DEK_FILE_NAME).exists())
            assertTrue(String(File(dir, NotesVaultRepository.BIO_TOKEN_FILE_NAME).readBytes()).startsWith("V2:"))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun testDeferredDecryptionWhenInitiallyLockedAndLockVaultZeroesMemory() = runBlocking {
        val dir = Files.createTempDirectory("zt_notes_lock_zero").toFile()
        try {
            val backend = FakeVaultCipherBackend()
            val prefs = NotesPreferences(InMemorySharedPreferences())
            val setupRepo = createRepo(dir, backend, prefs, initiallyLocked = false)
            setupRepo.saveNotes(listOf(SecureNote(id = "n1", title = "敏感记事", content = "SecretPayload")))
            setupRepo.lockVault()

            backend.vaultReadCount = 0
            val lockedRepo = createRepo(dir, backend, prefs, initiallyLocked = true)
            assertTrue(lockedRepo.isLocked())
            assertFalse(lockedRepo.debugHasInMemoryNotes())
            assertFalse(lockedRepo.debugHasSessionDek())

            // 未解锁前调用 loadNotes 绝不触发磁盘解密，也不写入内存
            assertTrue(lockedRepo.loadNotes().isEmpty())
            assertEquals(0, backend.vaultReadCount)
            assertFalse(lockedRepo.debugHasInMemoryNotes())

            // 解锁后按需解密加载
            val unlockedNotes = lockedRepo.unlockAndLoadNotes()
            assertEquals(1, unlockedNotes.size)
            assertTrue(backend.vaultReadCount >= 1)
            assertTrue(lockedRepo.debugHasInMemoryNotes())
            assertTrue(lockedRepo.debugHasSessionDek())

            // 锁定后彻底清零 DEK 与内存便签列表
            lockedRepo.lockVault()
            assertTrue(lockedRepo.isLocked())
            assertFalse(lockedRepo.debugHasInMemoryNotes())
            assertFalse(lockedRepo.debugHasSessionDek())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun testPreOpSnapshotRestoreAndCorruptFileIsolation() = runBlocking {
        val dir = Files.createTempDirectory("zt_notes_snapshot_corrupt").toFile()
        try {
            val backend = FakeVaultCipherBackend()
            val repo = createRepo(dir, backend)
            val original = listOf(SecureNote(id = "orig-1", title = "快照原版", content = "BeforeSync"))
            repo.saveNotes(original)

            assertTrue(repo.savePreOpSnapshot().isSuccess)
            assertTrue(repo.hasPreOpSnapshot())

            repo.saveNotes(listOf(SecureNote(id = "changed-2", title = "变更后", content = "AfterSync")))
            assertEquals("变更后", repo.loadNotes().first().title)

            val restoredCount = repo.restorePreOpSnapshot().getOrThrow()
            assertEquals(1, restoredCount)
            assertEquals("快照原版", repo.loadNotes().first().title)

            // 模拟 notes_vault.enc 密文损坏 -> 隔离原文件为 .corrupt.*，禁止静默覆盖
            repo.lockVault()
            File(dir, NotesVaultRepository.VAULT_FILE_NAME).writeBytes("V2:{\"aad\":\"notes_vault_v2\",\"data\":\"QUJDRA==\"}".toByteArray())
            val brokenRepo = createRepo(dir, backend)
            assertTrue(brokenRepo.loadNotes().isEmpty())
            assertNotNull(brokenRepo.getLastVaultError())
            assertTrue(dir.listFiles()?.any { it.name.contains(".corrupt.") } == true)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun testSecurityExceptionNeverIsolatesVault_lockedRejectsSave_andSingleImportMasksTitle() = runBlocking {
        val dir = Files.createTempDirectory("zt_notes_sec_ex").toFile()
        try {
            val prefs = NotesPreferences(InMemorySharedPreferences())
            prefs.setStrongBiometricEnabled(true, byteArrayOf(1, 2, 3, 4))
            prefs.setAppStartupLockEnabled(false)
            assertTrue("开启强生物识别时不可关闭启动锁", prefs.isAppStartupLockEnabled())

            val throwingBackend = object : NotesVaultRepository.VaultCipherBackend {
                override fun readVaultMigrating(file: File, purposeAad: ByteArray): Pair<ByteArray, Boolean> {
                    throw SecurityException("User not authenticated")
                }
                override fun writeVaultV2(file: File, plainBytes: ByteArray, purposeAad: ByteArray) {
                    throw SecurityException("Locked")
                }
                override fun readBioTokenMigrating(file: File, purposeAad: ByteArray): Pair<ByteArray, Boolean> =
                    throw SecurityException("Locked")
                override fun writeBioTokenV2(file: File, plainBytes: ByteArray, purposeAad: ByteArray) {}
            }
            val hardwareDekFile = File(dir, NotesVaultRepository.HARDWARE_DEK_FILE_NAME)
            hardwareDekFile.writeBytes(byteArrayOf(0x5A, 0x54, 0x4B, 0x02, 12) + ByteArray(24) { 0x11 })
            val vaultFile = File(dir, NotesVaultRepository.VAULT_FILE_NAME)
            vaultFile.writeBytes(byteArrayOf(0x5A, 0x54, 0x4B, 0x02, 12) + ByteArray(24) { 0x33 })
            val secRepo = NotesVaultRepository(
                filesDir = dir,
                cipherBackend = throwingBackend,
                preferences = prefs,
                initiallyLocked = false
            )
            assertTrue(secRepo.loadNotes().isEmpty())
            assertTrue("遇 SecurityException 时应保持锁定且绝不重命名隔离", secRepo.isLocked())
            assertTrue(vaultFile.exists())
            assertFalse(dir.listFiles()?.any { it.name.contains(".corrupt.") } == true)

            secRepo.clearVaultErrorAndReset()
            assertFalse("重置金库后须同步清除强生物识别绑定防止死锁", prefs.isStrongBiometricEnabled())

            // 验证锁定态拒绝 saveNotes，且导入单篇笔记不泄露明文标题
            val normalDir = Files.createTempDirectory("zt_notes_import_mask").toFile()
            try {
                val normalBackend = FakeVaultCipherBackend()
                val normalPrefs = NotesPreferences(InMemorySharedPreferences())
                val unlockedRepo = createRepo(normalDir, normalBackend, normalPrefs, initiallyLocked = false)
                val armored = SyncManager.exportSingleNoteEncrypted(
                    note = SecureNote(id = "secret-1", title = "TopSecretBankCode", content = "999888"),
                    passphraseChars = "ZT-TEST-1111-2222-3333".toCharArray(),
                    kdfParams = net.zerotrust.sync.ZeroTrustEnvelopeV3.KdfParams(memoryKb = 1024, iterations = 1, parallelism = 1)
                )
                val outcome = net.zerotrust.notes.sync.NotesBackupImportProcessor.tryImportWithKeyProvider(
                    repo = unlockedRepo,
                    rawText = armored,
                    explicitPassphrase = null,
                    deviceSyncKeyProvider = { "ZT-TEST-1111-2222-3333".toCharArray() }
                )
                assertTrue(outcome is net.zerotrust.notes.sync.NotesImportOutcome.Completed)
                val msg = (outcome as net.zerotrust.notes.sync.NotesImportOutcome.Completed).message
                assertFalse("导入成功提示严禁明文回显笔记标题", msg.contains("TopSecretBankCode"))

                unlockedRepo.lockVault()
                unlockedRepo.saveNotes(listOf(SecureNote(id = "evil", title = "OverwriteAttempt", content = "x")))
                val afterUnlock = unlockedRepo.unlockAndLoadNotes()
                assertFalse(afterUnlock.any { it.id == "evil" })
            } finally {
                normalDir.deleteRecursively()
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun attachmentSurvivesColdLoadAndUndoButOversizeWritePreservesOriginal() = runBlocking {
        val dir = Files.createTempDirectory("notes-media").toFile()
        try {
            val backend = FakeVaultCipherBackend()
            val prefs = NotesPreferences(InMemorySharedPreferences())
            val repo = createRepo(dir, backend, prefs)
            val image = SecureBytes.use(ByteArray(NoteAttachment.MAX_BYTES) { it.toByte() }) {
                NoteAttachment.fromEncoded(it, 1280, 800)
            }
            val note = SecureNote(title = "", content = "", attachments = listOf(image))
            repo.saveNotes(listOf(note))
            assertEquals(listOf(note), repo.loadNotes())
            repo.savePreOpSnapshot().getOrThrow()
            val large = List(5) { idx ->
                note.copy(id = "n$idx", attachments = List(4) { image.copy(id = "i$it") })
            }
            val file = File(dir, NotesVaultRepository.VAULT_FILE_NAME)
            val initial = file.readBytes()
            try {
                repo.saveNotes(large)
                assertEquals(NotesVaultEncoding.LIMIT_MESSAGE, repo.getLastVaultError())
                assertEquals(listOf(note), repo.loadNotes())
                assertTrue(initial.contentEquals(file.readBytes()))
            } finally {
                initial.fill(0)
            }
            repo.saveNotes(listOf(note.copy(title = "new")))
            assertTrue(repo.getLastVaultError() == null)
            repo.restorePreOpSnapshot().getOrThrow()
            repo.lockVault()
            assertTrue(repo.loadNotes().isEmpty())
            assertEquals(listOf(note), createRepo(dir, backend, prefs).loadNotes())
        } finally {
            dir.deleteRecursively()
        }
        Unit
    }

    @Test
    fun dirtyCallbackOnlyForSuccessfulLocalChangesAndUndo() = runBlocking {
        val dir = Files.createTempDirectory("dirty-notes").toFile()
        try {
            val repo = createRepo(dir)
            var count = 0
            repo.onMutation = { count++ }
            repo.loadNotes()
            assertEquals(0, count)
            val first = SecureNote(id = "1", title = "one", content = "draft")
            repo.saveNotes(listOf(first))
            assertEquals(1, count)
            repo.savePreOpSnapshot().getOrThrow()
            repo.saveNotes(listOf(first.copy(content = "accepted")), twoWaySync = true)
            assertEquals(1, count)
            repo.restorePreOpSnapshot().getOrThrow()
            assertEquals(2, count)
            assertEquals(listOf(first), repo.loadNotes())
            repo.lockVault()
            repo.saveNotes(emptyList())
            assertEquals(2, count)
        } finally {
            dir.deleteRecursively()
        }
    }
}
