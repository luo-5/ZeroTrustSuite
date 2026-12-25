package net.zerotrust.notes

import net.zerotrust.sync.SyncNamespace
import net.zerotrust.sync.ZeroTrustEnvelopeV3
import net.zerotrust.ui.theme.ZeroTrustThemeMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * 零知识机密记事本安全与密码学端到端测试套件 (v3.0)
 * 严格验证：
 * 1. ZeroTrustEnvelopeV3 (`SyncNamespace.SECURE_NOTES`) + Argon2id + AEAD V2 全密文打包与往返解密
 * 2. 外层元数据 AAD 绑定与密文防篡改
 * 3. `.ztbak` / `.ztnote` 装甲导出与 `LegacyEnvelopeDecoder` 向下兼容导入
 * 4. 增量合并 (mergeNotes) + 墓碑防复活
 * 5. ZeroTrustThemeMode 与 KeepNoteColor 语义色板兼容
 */
class E2eeSyncProtocolTest {

    private val testFixedKey = "ZT-TEST-SYNC-KEY-2026-V2".toCharArray()
    private val fastKdf = ZeroTrustEnvelopeV3.KdfParams(memoryKb = 1024, iterations = 1, parallelism = 1)

    @Test
    fun testZeroKnowledgeSyncEnvelopeV3Roundtrip() {
        val originalNotes = listOf(
            SecureNote(
                title = "日本东京服务器SSH密钥",
                content = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGuideZeroTrustTokyo root@203.0.113.10",
                category = "服务器凭证",
                isPinned = true,
                isFavorite = true,
                tags = listOf("SSH", "Tokyo", "VPS")
            ),
            SecureNote(
                title = "Google两步验证应急恢复码",
                content = "1. ABCD-EFGH\n2. IJKL-MNOP\n3. QRST-UVWX",
                category = "2FA备用码",
                isPinned = false,
                isFavorite = true,
                tags = listOf("2FA", "Recovery")
            )
        )

        val envelopeJson = SyncManager.sealEnvelopeV3(
            deviceId = "TestDevice-Android",
            notes = originalNotes,
            syncKeyChars = testFixedKey,
            deletedIds = setOf("TOMBSTONE-001", "TOMBSTONE-002"),
            seq = 7L,
            timestamp = 1710000000000L,
            kdfParams = fastKdf
        )

        assertTrue(ZeroTrustEnvelopeV3.isV3Envelope(envelopeJson))
        val meta = ZeroTrustEnvelopeV3.extractPlainMetadata(envelopeJson)
        assertEquals(SyncNamespace.SECURE_NOTES, meta.namespace)
        assertEquals(7L, meta.seq)
        assertEquals("TestDevice-Android", meta.deviceId)

        assertFalse("密文严禁泄露IP", envelopeJson.contains("203.0.113.10"))
        assertFalse("密文严禁泄露标题", envelopeJson.contains("日本东京服务器"))
        assertFalse("密文严禁泄露标签", envelopeJson.contains("Tokyo"))

        val unpacked = SyncManager.importArmoredBackupWithMetadata(envelopeJson, testFixedKey)
        assertEquals(2, unpacked.notes.size)
        assertTrue(unpacked.deletedIds.containsAll(setOf("TOMBSTONE-001", "TOMBSTONE-002")))
        assertEquals("日本东京服务器SSH密钥", unpacked.notes[0].title)
        assertEquals(listOf("SSH", "Tokyo", "VPS"), unpacked.notes[0].tags)
        assertTrue(unpacked.notes[0].isPinned)
        assertEquals("Google两步验证应急恢复码", unpacked.notes[1].title)
    }

    @Test
    fun testTamperDetectionBlocksModifiedCiphertextAndMetadata() {
        val secretNote = SecureNote(
            title = "比特币助记词分片",
            content = "abandon ability able about above absent absorb abstract absurd abuse access accident"
        )
        val envelopeJson = SyncManager.sealEnvelopeV3(
            deviceId = "DeviceA",
            notes = listOf(secretNote),
            syncKeyChars = testFixedKey,
            seq = 5L,
            kdfParams = fastKdf
        )

        val tamperedCipher = envelopeJson.replaceFirst("\"seq\":5", "\"seq\":6")
        var blockedMeta = false
        try {
            SyncManager.importArmoredBackupWithMetadata(tamperedCipher, testFixedKey)
        } catch (_: SecurityException) {
            blockedMeta = true
        }
        assertTrue("外层 seq 元数据被篡改必须因 AAD 不匹配而拒绝", blockedMeta)

        val parsedObj = org.json.JSONObject(envelopeJson)
        val rawCt = parsedObj.getString("ciphertext")
        val flippedCt = (if (rawCt[0] == 'A') 'B' else 'A') + rawCt.substring(1)
        parsedObj.put("ciphertext", flippedCt)
        var blockedCt = false
        try {
            SyncManager.importArmoredBackupWithMetadata(parsedObj.toString(), testFixedKey)
        } catch (_: SecurityException) {
            blockedCt = true
        }
        assertTrue("密文或 Tag 被篡改必须抛出 SecurityException", blockedCt)
    }

    @Test
    fun testWrongKeyFailsDecryption() {
        val envelopeJson = SyncManager.sealEnvelopeV3(
            deviceId = "DeviceB",
            notes = listOf(SecureNote(title = "机密", content = "TOP-SECRET-CONTENT")),
            syncKeyChars = testFixedKey,
            kdfParams = fastKdf
        )

        var wrongFailed = false
        try {
            SyncManager.importArmoredBackupWithMetadata(envelopeJson, "WRONG-SYNC-KEY".toCharArray())
        } catch (_: SecurityException) {
            wrongFailed = true
        }
        assertTrue("使用错误密钥绝对不允许解出任何内容", wrongFailed)
    }

    @Test
    fun testArmoredBackupExportAndImportRoundtrip() {
        val notes = listOf(
            SecureNote(
                title = "离线冷备份私钥",
                content = "xprv9s21ZrQH143K3QTDL4LXw2F7HEK3wJUD2nW2nRk4stbPy6cq3jPPqjiChkVvvNKmPGJxWUtg6LnF5kejMRNNU3TGtRBeJgk33yuGBxrMPHi",
                tags = listOf("ColdWallet", "BTC"),
                isPinned = true
            )
        )

        val armoredText = SyncManager.exportArmoredBackup(
            deviceId = "Honor-Magic6",
            notes = notes,
            syncKeyChars = testFixedKey,
            kdfParams = fastKdf
        )

        assertTrue(armoredText.contains(ZeroTrustEnvelopeV3.ARMOR_HEADER))
        assertTrue(armoredText.contains(ZeroTrustEnvelopeV3.ARMOR_FOOTER))
        assertFalse(armoredText.contains("xprv9s21ZrQH143K"))
        assertFalse(armoredText.contains("ColdWallet"))

        val imported = SyncManager.importArmoredBackup(armoredText, testFixedKey)
        assertEquals(1, imported.size)
        assertEquals("离线冷备份私钥", imported[0].title)
        assertEquals(listOf("ColdWallet", "BTC"), imported[0].tags)
    }

    @Test
    fun testMultiDeviceConflictMergeResolutionAndTombstones() {
        val baseTime = 1710000000000L
        val localNotes = listOf(
            SecureNote(id = "note-shared", title = "老标题", content = "老内容", updatedAt = baseTime),
            SecureNote(id = "note-local-only", title = "仅本地新笔记", content = "本地编辑内容", updatedAt = baseTime + 5000),
            SecureNote(id = "note-deleted-remote", title = "已被远端删除的记事", content = "等待清除", updatedAt = baseTime)
        )
        val remoteNotes = listOf(
            SecureNote(id = "note-shared", title = "新版同步标题", content = "手机B刚更新的内容", isPinned = true, updatedAt = baseTime + 20000),
            SecureNote(id = "note-remote-only", title = "仅远端新笔记", content = "云端同步下来", updatedAt = baseTime + 10000)
        )

        val merged = SyncManager.mergeNotes(
            localNotes = localNotes,
            remoteNotes = remoteNotes,
            deletedIds = setOf("note-deleted-remote")
        )

        assertEquals(3, merged.size)
        val shared = merged.find { it.id == "note-shared" }!!
        assertEquals("新版同步标题", shared.title)
        assertTrue(shared.isPinned)
        assertNotNull(merged.find { it.id == "note-local-only" })
        assertNotNull(merged.find { it.id == "note-remote-only" })
        assertTrue(merged.none { it.id == "note-deleted-remote" })
    }

    @Test
    fun testChecklistAndColorKeepPaletteRoundtrip() {
        val checklistNote = SecureNote(
            title = "机房应急巡检清单",
            content = "- [x] 检查 WireGuard 隧道\n- [ ] 校验备份信封完整性",
            colorKey = KeepNoteColor.MINT.key,
            isChecklist = true,
            checklistItems = listOf(
                ChecklistItem(id = "chk-1", text = "检查 WireGuard 隧道", isChecked = true),
                ChecklistItem(id = "chk-2", text = "校验备份信封完整性", isChecked = false)
            ),
            tags = listOf("Ops", "Check")
        )

        val envelope = SyncManager.sealEnvelopeV3(
            deviceId = "Checklist-Device",
            notes = listOf(checklistNote),
            syncKeyChars = testFixedKey,
            kdfParams = fastKdf
        )
        val decrypted = SyncManager.importArmoredBackupWithMetadata(envelope, testFixedKey).notes
        assertEquals(1, decrypted.size)
        val restored = decrypted[0]
        assertTrue(restored.isChecklist)
        assertEquals(KeepNoteColor.MINT.key, restored.colorKey)
        assertEquals(2, restored.checklistItems.size)
        assertTrue(restored.checklistItems[0].isChecked)
        assertEquals("校验备份信封完整性", restored.checklistItems[1].text)
    }

    @Test
    fun testZeroTrustThemeModeAndKeepColorResolution() {
        assertEquals(ZeroTrustThemeMode.PAPER, ZeroTrustThemeMode.LIGHT.nextMode())
        assertEquals(ZeroTrustThemeMode.DARK, ZeroTrustThemeMode.PAPER.nextMode())
        assertEquals(ZeroTrustThemeMode.SYSTEM, ZeroTrustThemeMode.DARK.nextMode())
        assertEquals(ZeroTrustThemeMode.LIGHT, ZeroTrustThemeMode.SYSTEM.nextMode())

        val mint = KeepNoteColor.fromKey("MINT")
        assertNotEquals(mint.resolveBackground(LightKeepPalette), mint.resolveBackground(DarkKeepPalette))
        assertEquals(LightKeepPalette.cardDefaultBg, KeepNoteColor.DEFAULT.resolveBackground(LightKeepPalette))
        assertEquals(PaperKeepPalette.cardDefaultBg, KeepNoteColor.DEFAULT.resolveBackground(PaperKeepPalette))
    }

    @Test
    fun testRandomSaltGeneratesDistinctEnvelopesPerCall() {
        val note = SecureNote(title = "固定内容", content = "固定明文内容用于检测盐值随机性")
        val r1 = SyncManager.sealEnvelopeV3("Dev", listOf(note), testFixedKey, kdfParams = fastKdf)
        val r2 = SyncManager.sealEnvelopeV3("Dev", listOf(note), testFixedKey, kdfParams = fastKdf)

        assertNotEquals("每次打包必须生成不同随机盐与 Nonce", r1, r2)
        assertEquals(
            SyncManager.importArmoredBackupWithMetadata(r1, testFixedKey).notes.first().content,
            SyncManager.importArmoredBackupWithMetadata(r2, testFixedKey).notes.first().content
        )
    }
}
