package net.zerotrust.authenticator

import net.zerotrust.sync.ZeroTrustEnvelopeV3
import org.junit.Assert.*
import org.junit.Test
import java.util.Base64

class EncryptedBackupTest {

    @Test
    fun testExportAndImportSuccess() {
        val accounts = listOf(
            TotpAccount(name = "alice@example.com", issuer = "GitHub", secretKey = "JBSWY3DPEHPK3PRP", isPinned = true),
            TotpAccount(name = "bob@corp.internal", issuer = "AWS", secretKey = "KRSXG5CTMVRXEZLU", digits = 8, period = 60, algorithm = "HmacSHA256")
        )
        val password = "StrongMasterPassword123!".toCharArray()
        val backupJson = EncryptedBackupManager.exportEncryptedBackup(accounts, password)
        assertTrue(backupJson.contains(ZeroTrustEnvelopeV3.MAGIC))

        val restored = EncryptedBackupManager.importEncryptedBackup(backupJson, password)
        assertEquals(2, restored.size)
        assertEquals("GitHub", restored[0].issuer)
        assertEquals("alice@example.com", restored[0].name)
        assertEquals("JBSWY3DPEHPK3PRP", restored[0].secretKey)
        assertTrue(restored[0].isPinned)
        assertEquals("AWS", restored[1].issuer)
        assertEquals(8, restored[1].digits)
        assertEquals(60, restored[1].period)
        assertEquals("HmacSHA256", restored[1].algorithm)
        assertFalse(restored[1].isPinned)
    }

    @Test
    fun testOtpAuthUriGenerationAndFingerprintDeduplication() {
        val account1 = TotpAccount(
            name = "alice@example.com",
            issuer = "GitHub",
            secretKey = "JBSWY3DPEHPK3PRP",
            digits = 6,
            period = 30,
            algorithm = "HmacSHA1"
        )
        val uri = account1.toOtpAuthUri()
        assertTrue(uri.startsWith("otpauth://totp/"))

        val parsed = OtpUriParser.parse(uri)
        assertNotNull(parsed)
        assertEquals(account1.issuer, parsed!!.issuer)
        assertEquals(account1.name, parsed.name)
        assertEquals(account1.secretKey, parsed.secretKey)
        assertEquals(account1.normalizedFingerprint(), parsed.normalizedFingerprint())
    }

    @Test(expected = SecurityException::class)
    fun testWrongPasswordThrows() {
        val accounts = listOf(
            TotpAccount(name = "user", issuer = "Service", secretKey = "JBSWY3DPEHPK3PRP")
        )
        val backupJson = EncryptedBackupManager.exportEncryptedBackup(accounts, "correct-pwd".toCharArray())
        EncryptedBackupManager.importEncryptedBackup(backupJson, "wrong-pwd".toCharArray())
    }

    @Test(expected = SecurityException::class)
    fun testSingleBitTamperThrows() {
        val accounts = listOf(
            TotpAccount(name = "user", issuer = "Service", secretKey = "JBSWY3DPEHPK3PRP")
        )
        val password = "secret-pass".toCharArray()
        val backupJson = EncryptedBackupManager.exportEncryptedBackup(accounts, password)

        // Parse JSON and tamper 1 byte in ciphertext
        val obj = org.json.JSONObject(backupJson)
        val cipherBytes = Base64.getDecoder().decode(obj.getString("ciphertext"))
        cipherBytes[0] = (cipherBytes[0].toInt() xor 0x01).toByte()
        obj.put("ciphertext", Base64.getEncoder().encodeToString(cipherBytes))

        EncryptedBackupManager.importEncryptedBackup(obj.toString(), password)
    }

    @Test(expected = SecurityException::class)
    fun testInvalidMagicThrows() {
        val accounts = listOf(TotpAccount(name = "u", issuer = "i", secretKey = "JBSWY3DPEHPK3PRP"))
        val backupJson = EncryptedBackupManager.exportEncryptedBackup(accounts, "pass123".toCharArray())
        val modified = backupJson.replace(ZeroTrustEnvelopeV3.MAGIC, "FAKE_BACKUP_MAGIC")
        EncryptedBackupManager.importEncryptedBackup(modified, "pass123".toCharArray())
    }

    @Test
    fun testEmptyBackup() {
        val accounts = emptyList<TotpAccount>()
        val password = "mypassword".toCharArray()
        val backupJson = EncryptedBackupManager.exportEncryptedBackup(accounts, password)
        val restored = EncryptedBackupManager.importEncryptedBackup(backupJson, password)
        assertTrue(restored.isEmpty())
    }

    @Test
    fun testDeletedTombstonesRoundtripAndNoOuterLeak() {
        val accounts = listOf(
            TotpAccount(name = "alice@example.com", issuer = "GitHub", secretKey = "JBSWY3DPEHPK3PRP")
        )
        val deletedAccount = TotpAccount(name = "old@corp.com", issuer = "Corp", secretKey = "KRSXG5CTMVRXEZLU")
        val tombstones = setOf(
            deletedAccount.tombstoneFingerprintHash(),
            deletedAccount.tombstoneIdHash()
        )
        val password = "SyncPassword!2026".toCharArray()
        val backupJson = EncryptedBackupManager.exportEncryptedBackup(
            accounts = accounts,
            backupPassword = password,
            deletedTombstones = tombstones
        )

        // 安全断言：外层 JSON 严禁暴露明文 deletedTombstones、accountCount 或任何密钥片段
        val outerJson = org.json.JSONObject(backupJson)
        assertFalse("外层 JSON 严禁暴露 deletedTombstones 字段", outerJson.has("deletedTombstones"))
        assertFalse("外层 JSON 严禁暴露 accountCount 字段", outerJson.has("accountCount"))
        assertFalse("备份文本严禁包含被删账号密钥", backupJson.contains("KRSXG5CTMVRXEZLU"))

        val unpacked = EncryptedBackupManager.importEncryptedBackupWithMetadata(backupJson, password)
        assertEquals(1, unpacked.accounts.size)
        assertEquals(2, unpacked.deletedTombstones.size)
        assertTrue(unpacked.deletedTombstones.containsAll(tombstones))

        // 验证旧版明文墓碑可平滑归一化为单向 SHA-256 墓碑
        val legacyRawFp = deletedAccount.legacyNormalizedFingerprint()
        assertFalse(TotpAccount.isHashedTombstone(legacyRawFp))
        val upgraded = TotpAccount.normalizeTombstoneToken(legacyRawFp)
        assertTrue(TotpAccount.isHashedTombstone(upgraded))
        assertEquals(deletedAccount.tombstoneLegacyFingerprintHash(), upgraded)
        assertFalse("单向哈希墓碑严禁包含原始密钥", upgraded.contains("KRSXG5CTMVRXEZLU"))
    }

    @Test
    fun testGoogleMigrationEncodeAndParseRoundtrip() {
        val accounts = (1..10).map { idx ->
            TotpAccount(
                name = "user$idx@example.com",
                issuer = "Service$idx",
                secretKey = "JBSWY3DPEHPK3PRP",
                digits = if (idx % 2 == 0) 8 else 6,
                period = 30,
                algorithm = if (idx % 3 == 0) "HmacSHA256" else "HmacSHA1"
            )
        }

        val uris = GoogleMigrationParser.encodeMigrationUris(accounts, maxPerBatch = 8)
        assertEquals(2, uris.size)
        assertTrue(uris[0].startsWith("otpauth-migration://offline?data="))
        assertTrue(uris[1].startsWith("otpauth-migration://offline?data="))

        val parsedBatch1 = GoogleMigrationParser.parse(uris[0])
        val parsedBatch2 = GoogleMigrationParser.parse(uris[1])
        assertEquals(8, parsedBatch1.size)
        assertEquals(2, parsedBatch2.size)

        val allParsed = parsedBatch1 + parsedBatch2
        for (i in accounts.indices) {
            assertEquals(accounts[i].issuer, allParsed[i].issuer)
            assertEquals(accounts[i].name, allParsed[i].name)
            assertEquals(accounts[i].secretKey, allParsed[i].secretKey)
            assertEquals(accounts[i].digits, allParsed[i].digits)
            assertEquals(accounts[i].algorithm, allParsed[i].algorithm)
        }
    }
}
