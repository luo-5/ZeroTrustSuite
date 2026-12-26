package net.zerotrust.notes.sync

import net.zerotrust.notes.ChecklistItem
import net.zerotrust.notes.SecureNote
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.UUID

class NotesMergePlannerTest {

    @Test
    fun testContentEquivalentSameFields() {
        val note1 = SecureNote(
            id = "note-1",
            title = "旅行计划",
            content = "1. 买机票\n2. 订酒店",
            tags = listOf("旅行", "计划"),
            colorKey = "BLUE",
            isPinned = true
        )
        val note2 = note1.copy(updatedAt = note1.updatedAt + 10_000)

        assertTrue(NotesMergePlanner.isContentEquivalent(note1, note2))
    }

    @Test
    fun testContentEquivalentChecklistDifference() {
        val item1 = ChecklistItem(id = "i1", text = "牛奶", isChecked = false)
        val item2 = ChecklistItem(id = "i2", text = "面包", isChecked = false)

        val note1 = SecureNote(
            id = "note-cl",
            title = "购物清单",
            content = "",
            isChecklist = true,
            checklistItems = listOf(item1, item2)
        )
        val note2 = note1.copy(
            checklistItems = listOf(item1, item2.copy(isChecked = true))
        )

        assertFalse(NotesMergePlanner.isContentEquivalent(note1, note2))
    }

    @Test
    fun testMergeDisjointNotes() {
        val local = listOf(
            SecureNote(id = "loc-1", title = "本地专属", content = "仅本地")
        )
        val remote = listOf(
            SecureNote(id = "rem-1", title = "云端新增", content = "仅云端")
        )

        val result = NotesMergePlanner.planMerge(local, remote)

        assertEquals(2, result.mergedNotes.size)
        assertEquals(1, result.addedFromCloudCount)
        assertEquals(0, result.conflictedCount)
        assertEquals(0, result.unchangedCount)
    }

    @Test
    fun testMergeIdenticalNotesNoConflict() {
        val note = SecureNote(id = "same-1", title = "一致笔记", content = "内容完全相同")
        val local = listOf(note.copy(updatedAt = 1000L))
        val remote = listOf(note.copy(updatedAt = 2000L))

        val result = NotesMergePlanner.planMerge(local, remote)

        assertEquals(1, result.mergedNotes.size)
        assertEquals(0, result.addedFromCloudCount)
        assertEquals(0, result.conflictedCount)
        assertEquals(1, result.unchangedCount)
        assertEquals(2000L, result.mergedNotes[0].updatedAt)
    }

    @Test
    fun testMergeConcurrentConflictForksRemote() {
        val localNote = SecureNote(
            id = "conflict-note",
            title = "会议纪要",
            content = "本地设备修改的结论A",
            tags = listOf("工作"),
            updatedAt = 1730000000000L
        )
        val remoteNote = SecureNote(
            id = "conflict-note",
            title = "会议纪要",
            content = "其他设备修改的结论B",
            tags = listOf("工作"),
            updatedAt = 1730000500000L
        )

        val result = NotesMergePlanner.planMerge(
            localNotes = listOf(localNote),
            remoteNotes = listOf(remoteNote),
            currentTimeMs = 1730001000000L
        )

        // 期望产生 2 篇笔记：保留原 id 本地版 + 分叉云端副本
        assertEquals(2, result.mergedNotes.size)
        assertEquals(1, result.conflictedCount)
        assertEquals(1, result.forkedNotes.size)

        val localResult = result.mergedNotes.first { it.id == "conflict-note" }
        assertEquals("本地设备修改的结论A", localResult.content)
        assertEquals("会议纪要", localResult.title)

        val forkedResult = result.forkedNotes.first()
        assertNotEquals("conflict-note", forkedResult.id)
        assertEquals("其他设备修改的结论B", forkedResult.content)
        assertTrue(forkedResult.title.contains("会议纪要 (云端副本"))
        assertTrue(forkedResult.tags.contains("冲突副本"))
    }

    @Test
    fun testMergeTombstoneRespectsDeletedIds() {
        val local = listOf(SecureNote(id = "del-1", title = "已删本地", content = "x"))
        val remote = listOf(SecureNote(id = "del-2", title = "已删云端", content = "y"))
        val deletedIds = setOf("del-1", "del-2")

        val result = NotesMergePlanner.planMerge(local, remote, deletedIds = deletedIds)
        assertEquals(0, result.mergedNotes.size)
    }

    @Test
    fun testConsolidateMultipleSnapshots() {
        val noteA1 = SecureNote(id = "noteA", title = "A旧版", content = "1", updatedAt = 100L)
        val noteA2 = SecureNote(id = "noteA", title = "A新版", content = "2", updatedAt = 200L)
        val noteB = SecureNote(id = "noteB", title = "B", content = "B", updatedAt = 150L)

        val snap1 = NotesMergePlanner.VersionNotesSnapshot(
            versionId = "v_01",
            versionTimestamp = 1000L,
            notes = listOf(noteA1)
        )
        val snap2 = NotesMergePlanner.VersionNotesSnapshot(
            versionId = "v_02",
            versionTimestamp = 2000L,
            notes = listOf(noteA2, noteB)
        )

        val consolidated = NotesMergePlanner.consolidateVersionSnapshots(listOf(snap1, snap2))
        assertEquals(2, consolidated.size)
        val foundA = consolidated.first { it.id == "noteA" }
        assertEquals("A新版", foundA.title)
    }

    @Test
    fun testThreeWayFastForwardAndTrueConflictWithBaselineHashes() {
        val baseTime = 1_750_000_000_000L
        val baseline = SecureNote(
            id = "n-3way",
            title = "共享基线",
            content = "初始正文",
            tags = listOf("A", "B"),
            updatedAt = baseTime
        )
        val baselineDiffTagOrder = baseline.copy(tags = listOf("B", "A"), updatedAt = baseTime + 5000L)
        assertEquals(
            "标签顺序与时间戳差异不应改变内容哈希",
            NotesMergePlanner.computeContentHash(baseline),
            NotesMergePlanner.computeContentHash(baselineDiffTagOrder)
        )

        val baselines = mapOf(baseline.id to NotesMergePlanner.computeContentHash(baseline))

        // 1. 仅云端修改、本地未改 -> Fast-forward 更新且统计 updatedFromCloudCount == 1、无冲突副本
        val cloudOnlyUpdated = baseline.copy(content = "云端新改", updatedAt = baseTime + 1000L)
        val ffPlan = NotesMergePlanner.planMerge(
            localNotes = listOf(baseline),
            remoteNotes = listOf(cloudOnlyUpdated),
            currentTimeMs = baseTime + 2000L,
            baselineHashes = baselines
        )
        assertEquals(0, ffPlan.conflictedCount)
        assertEquals(1, ffPlan.updatedFromCloudCount)
        assertEquals(1, ffPlan.mergedNotes.size)
        assertEquals("云端新改", ffPlan.mergedNotes.single().content)

        // 2. 仅本地修改、云端未改 -> 保留本地且无冲突副本
        val localOnlyUpdated = baseline.copy(content = "本地新改", updatedAt = baseTime + 1000L)
        val localPlan = NotesMergePlanner.planMerge(
            localNotes = listOf(localOnlyUpdated),
            remoteNotes = listOf(baseline),
            currentTimeMs = baseTime + 2000L,
            baselineHashes = baselines
        )
        assertEquals(0, localPlan.conflictedCount)
        assertEquals(0, localPlan.updatedFromCloudCount)
        assertEquals("本地新改", localPlan.mergedNotes.single().content)

        // 3. 双端均偏离基线且内容不同 -> 必须产生冲突副本并保留本地主本
        val conflictPlan = NotesMergePlanner.planMerge(
            localNotes = listOf(localOnlyUpdated),
            remoteNotes = listOf(cloudOnlyUpdated),
            currentTimeMs = baseTime + 2000L,
            baselineHashes = baselines
        )
        assertEquals(1, conflictPlan.conflictedCount)
        assertEquals(2, conflictPlan.mergedNotes.size)
        assertEquals("本地新改", conflictPlan.mergedNotes.first { it.id == "n-3way" }.content)
        assertEquals(1, conflictPlan.forkedNotes.size)
        assertTrue(conflictPlan.forkedNotes.single().title.contains("云端副本"))
        assertTrue("冲突副本" in conflictPlan.forkedNotes.single().tags)
    }

    @Test
    fun deletionRetiresOriginalIdButPreservesConcurrentChanges() {
        val base = SecureNote(id = "a", title = "local", content = "before", updatedAt = 12)
        val hashes = mapOf(base.id to NotesMergePlanner.computeContentHash(base))
        for (time in listOf(12L, 30L)) {
            val edited = base.copy(content = "after", updatedAt = time)
            for (localChange in listOf(true, false)) {
                val result = NotesMergePlanner.planMerge(
                    if (localChange) listOf(edited) else emptyList(),
                    if (localChange) emptyList() else listOf(edited),
                    setOf(base.id), baselineHashes = hashes
                )
                assertEquals(1, result.conflictedCount)
                assertNotEquals(base.id, result.mergedNotes.single().id)
                assertEquals("after", result.mergedNotes.single().content)
            }
        }
        assertTrue(NotesMergePlanner.planMerge(
            listOf(base), emptyList(), setOf(base.id), baselineHashes = hashes
        ).mergedNotes.isEmpty())
    }
}
