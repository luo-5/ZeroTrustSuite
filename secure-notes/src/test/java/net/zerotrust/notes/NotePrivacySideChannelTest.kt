package net.zerotrust.notes

import net.zerotrust.notes.sync.DeletedNotesRecoverySession
import net.zerotrust.ui.security.ReAuthAction
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.Locale

/**
 * 验证锁定便签全链路防侧信道策略：
 * 1. BiometricPrompt 标题固定为通用文案 `"解锁私密记事"`，严禁出现真实标题
 * 2. 未解锁便签的独占标签从抽屉隐藏，解锁后自动恢复
 * 3. 搜索与标签筛选禁止命中未解锁便签密文元数据
 * 4. 标题字母排序 (`TITLE_ASC`) 隔离未解锁便签，防止通过位置推断字母序
 * 5. 历史版本找回列表支持完整展示（无 `.take(8)` 截断）
 */
class NotePrivacySideChannelTest {

    @Test
    fun testUnlockPromptTitleNeverContainsRealNoteTitle() {
        val secretTitle = "BankAccount-Pin-994182"
        assertEquals("解锁私密记事", NotePrivacyPolicy.UNLOCK_PRIVATE_NOTE_PROMPT_TITLE)
        assertEquals("解锁私密记事", ReAuthAction.UNLOCK_PRIVATE_NOTE.promptTitle)
        assertFalse(ReAuthAction.UNLOCK_PRIVATE_NOTE.promptTitle.contains(secretTitle))

        val lockedNote = SecureNote(id = "locked-1", title = secretTitle, content = "top secret", isLocked = true)
        assertEquals(
            NotePrivacyPolicy.MASKED_LOCKED_NOTE_TITLE,
            NotePrivacyPolicy.displayTitleForListOrPreview(lockedNote, emptySet())
        )
        assertEquals(
            secretTitle,
            NotePrivacyPolicy.displayTitleForListOrPreview(lockedNote, setOf("locked-1"))
        )
    }

    @Test
    fun testDrawerLabelsAndSearchFilterHidePrivateMetadataUntilUnlocked() {
        val lockedOnlyNote = SecureNote(
            id = "locked-1",
            title = "SwissVaultPassphrase",
            content = "mnemonic words alpha bravo",
            isLocked = true,
            tags = listOf("PrivateVaultTag", "SharedTag")
        )
        val normalNote = SecureNote(
            id = "normal-1",
            title = "Grocery List",
            content = "Milk and eggs",
            isLocked = false,
            tags = listOf("SharedTag", "Daily")
        )
        val notes = listOf(lockedOnlyNote, normalNote)
        val customLabels = listOf("PrivateVaultTag", "Daily")

        // 未解锁时，"PrivateVaultTag" 仅归属于锁定便签，必须从抽屉列表中剔除
        val hiddenLabels = NotePrivacyPolicy.visibleDrawerLabels(notes, customLabels, emptySet())
        assertFalse("私密便签独占标签严禁泄露到抽屉", "PrivateVaultTag" in hiddenLabels)
        assertTrue("SharedTag" in hiddenLabels)
        assertTrue("Daily" in hiddenLabels)

        // 搜索真实标题、内容或私有标签，未解锁私密便签严禁被命中
        assertFalse(
            NotePrivacyPolicy.matchesFilter(lockedOnlyNote, KeepDrawerSection.NOTES, null, null, "Swiss", emptySet())
        )
        assertFalse(
            NotePrivacyPolicy.matchesFilter(lockedOnlyNote, KeepDrawerSection.NOTES, null, null, "alpha", emptySet())
        )
        assertFalse(
            NotePrivacyPolicy.matchesFilter(lockedOnlyNote, KeepDrawerSection.LABEL, "PrivateVaultTag", null, "", emptySet())
        )
        // 搜索掩码通用文案允许命中锁定的占位卡
        assertTrue(
            NotePrivacyPolicy.matchesFilter(lockedOnlyNote, KeepDrawerSection.NOTES, null, null, "私密", emptySet())
        )

        // 会话解锁后，私有标签与搜索立即恢复
        val unlockedIds = setOf("locked-1")
        val revealedLabels = NotePrivacyPolicy.visibleDrawerLabels(notes, customLabels, unlockedIds)
        assertTrue("PrivateVaultTag" in revealedLabels)
        assertTrue(
            NotePrivacyPolicy.matchesFilter(lockedOnlyNote, KeepDrawerSection.NOTES, null, null, "Swiss", unlockedIds)
        )
        assertTrue(
            NotePrivacyPolicy.matchesFilter(lockedOnlyNote, KeepDrawerSection.LABEL, "PrivateVaultTag", null, "", unlockedIds)
        )
    }

    @Test
    fun testTitleSortIsolatesLockedHiddenNotesFromAlphabeticalComparison() {
        val alpha = SecureNote(id = "n-alpha", title = "Alpha", content = "a", updatedAt = 100L)
        val zulu = SecureNote(id = "n-zulu", title = "Zulu", content = "z", updatedAt = 200L)
        val lockedBeta = SecureNote(
            id = "n-locked-beta",
            title = "BetaSecret",
            content = "secret",
            isLocked = true,
            updatedAt = 999L
        )
        val lockedDelta = SecureNote(
            id = "n-locked-delta",
            title = "DeltaSecret",
            content = "secret2",
            isLocked = true,
            updatedAt = 500L
        )

        val sortedHidden = NotePrivacyPolicy.sortNotes(
            notes = listOf(zulu, lockedBeta, alpha, lockedDelta),
            sortOrder = NoteSortOrder.TITLE_ASC,
            sessionUnlockedIds = emptySet(),
            locale = Locale.US
        )
        // 所有公开便签按标题排序在前 (Alpha, Zulu)，锁定未解锁便签隔离于末尾并按 updatedAt 倒序 (Beta 999 -> Delta 500)
        assertEquals(listOf("n-alpha", "n-zulu", "n-locked-beta", "n-locked-delta"), sortedHidden.map { it.id })

        // 一旦解锁，Beta 与 Delta 正常参与字母序排列
        val sortedUnlocked = NotePrivacyPolicy.sortNotes(
            notes = listOf(zulu, lockedBeta, alpha, lockedDelta),
            sortOrder = NoteSortOrder.TITLE_ASC,
            sessionUnlockedIds = setOf("n-locked-beta", "n-locked-delta"),
            locale = Locale.US
        )
        assertEquals(listOf("n-alpha", "n-locked-beta", "n-locked-delta", "n-zulu"), sortedUnlocked.map { it.id })
    }

    @Test
    fun testDeletedRecoverySessionRetainsMoreThanEightItemsWithoutTruncation() {
        val candidates = (1..12).map { idx ->
            SecureNote(id = "del-$idx", title = "Recovered-$idx", content = "Body-$idx", isLocked = idx % 2 == 0)
        }
        val session = DeletedNotesRecoverySession(
            sourceLabel = "云端历史快照",
            remoteNotes = candidates,
            remoteDeletedIds = emptySet(),
            deletedCandidates = candidates,
            selectedVersionCount = 3
        )
        assertEquals(12, session.deletedCandidates.size)
        // 验证所有锁定候选的列表展示标题均严格掩码
        session.deletedCandidates.filter { it.isLocked }.forEach { lockedCandidate ->
            assertEquals("私密记事", NotePrivacyPolicy.displayTitleForListOrPreview(lockedCandidate, emptySet()))
        }
    }

    @Test
    fun testTrashedLockedNotePrivateTagsNeverLeakIntoDrawerLabels_andSessionGuardBlocksStaleWrites() {
        val trashedLockedNote = SecureNote(
            id = "trashed-locked-1",
            title = "SecretSeed",
            content = "seed",
            isLocked = true,
            isTrashed = true,
            tags = listOf("HiddenTrashSecretTag")
        )
        val visibleLabels = NotePrivacyPolicy.visibleDrawerLabels(
            notes = listOf(trashedLockedNote),
            customLabels = listOf("HiddenTrashSecretTag", "PublicTag"),
            sessionUnlockedIds = emptySet()
        )
        assertFalse("回收站中未解锁加密笔记的独占标签严禁泄露到抽屉", "HiddenTrashSecretTag" in visibleLabels)
        assertTrue("PublicTag" in visibleLabels)

        val guard = net.zerotrust.notes.ui.NotesSessionGuard()
        var locked = false
        val gen1 = guard.current()
        assertTrue(guard.isActive(gen1) { locked })
        locked = true
        guard.invalidateOnLock()
        locked = false
        assertFalse("跨锁定边界的旧代际异步结果必须被拒绝写入 UI", guard.isActive(gen1) { locked })
    }

    @Test
    fun lockedRowsHaveStablePositionAcrossSortModesAndHidePinAndColor() {
        val visible = SecureNote(id = "c", title = "public", content = "example")
        val hidden = visible.copy(id = "b", isLocked = true, isPinned = true, colorKey = "RED")
        val earlier = hidden.copy(id = "a", title = "second", createdAt = 1, updatedAt = 1)
        for (mode in NoteSortOrder.entries) {
            val result = NotePrivacyPolicy.sortNotes(listOf(hidden, visible, earlier), mode, emptySet())
            assertEquals(listOf("c", "a", "b"), result.map { it.id })
        }
        assertFalse(NotePrivacyPolicy.showAsPinned(hidden, emptySet()))
        assertTrue(NotePrivacyPolicy.showAsPinned(hidden, setOf("b")))
        assertFalse(NotePrivacyPolicy.matchesFilter(hidden, KeepDrawerSection.NOTES, null, "RED", "", emptySet()))
        val state = net.zerotrust.notes.ui.NotesUiState(notes = listOf(hidden), customLabels = listOf("sample"))
        assertTrue(state.locked().customLabels.isEmpty())
    }
}
