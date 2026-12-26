package net.zerotrust.notes

import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDecoration
import org.junit.Assert.*
import org.junit.Test

class TrashAndMarkdownPolicyTest {

    @Test
    fun testSecureNoteTrashedAtSerializationAndLegacyFallback() {
        val t0 = 1_750_000_000_000L
        val trashedNote = SecureNote(
            id = "n-trash-1",
            title = "待销毁",
            content = "内容",
            updatedAt = t0 - 10_000L,
            isTrashed = true,
            trashedAt = t0
        )
        val restored = SecureNote.fromJson(trashedNote.toJson())
        assertTrue(restored.isTrashed)
        assertEquals(t0, restored.trashedAt)

        // 向后兼容：旧版回收站 JSON 无 trashedAt 字段时，回退取 updatedAt 启动 30 天计时
        val legacyJson = trashedNote.toJson().apply { remove("trashedAt") }
        val legacyRestored = SecureNote.fromJson(legacyJson)
        assertEquals(t0 - 10_000L, legacyRestored.trashedAt)

        // 非回收站笔记即便历史 json 带值，解析时 trashedAt 应归零
        val activeJson = trashedNote.copy(isTrashed = false, trashedAt = t0).toJson()
        assertEquals(0L, SecureNote.fromJson(activeJson).trashedAt)
    }

    @Test
    fun testThirtyDayTrashAutoPurgePolicy() {
        val now = 1_760_000_000_000L
        val thirtyDaysMs = NotesVaultRepository.TRASH_RETENTION_MS

        val expiredTrashed = SecureNote(
            id = "expired",
            title = "31天前删除",
            content = "old",
            isTrashed = true,
            trashedAt = now - thirtyDaysMs - 1000L
        )
        val recentTrashed = SecureNote(
            id = "recent",
            title = "5天前删除",
            content = "keep",
            isTrashed = true,
            trashedAt = now - (5L * 24 * 60 * 60 * 1000L)
        )
        val activeOld = SecureNote(
            id = "active",
            title = "活跃老笔记",
            content = "must keep",
            updatedAt = now - (100L * 24 * 60 * 60 * 1000L),
            isTrashed = false,
            trashedAt = 0L
        )

        val result = NotesVaultRepository.purgeExpiredTrashedNotes(
            notes = listOf(expiredTrashed, recentTrashed, activeOld),
            nowMs = now
        )
        assertEquals(listOf("expired"), result.purgedIds)
        assertEquals(setOf("recent", "active"), result.keptNotes.map { it.id }.toSet())
    }

    @Test
    fun testRenderFormattedInlineMarkdownStyles() {
        val rich = renderFormattedInlineText("**加粗** 与 *斜体* 以及 ~~删除线~~ 还有 `code()`")
        assertTrue(rich.text.contains("加粗"))
        assertTrue(rich.text.contains("斜体"))
        assertTrue(rich.text.contains("删除线"))
        assertTrue(rich.text.contains("code()"))

        assertTrue(rich.spanStyles.any { it.item.fontWeight == FontWeight.Bold })
        assertTrue(rich.spanStyles.any { it.item.fontStyle == FontStyle.Italic })
        assertTrue(rich.spanStyles.any { it.item.textDecoration == TextDecoration.LineThrough })

        // 数学表达式不应误判为斜体
        val math = renderFormattedInlineText("计算 2 * 3 + 4 * 5 结果")
        assertFalse(math.spanStyles.any { it.item.fontStyle == FontStyle.Italic })
        assertTrue(math.text.contains("2 * 3 + 4 * 5"))
    }

    @Test
    fun longMarkdownLineAndUnclosedMarkersStayReadable() {
        val brackets = "[".repeat(32000) + "正文" + "]".repeat(32000)
        assertEquals(brackets, renderFormattedInlineText(brackets).text)
        assertEquals("未闭合`", renderFormattedInlineText("未闭合`").text)
        assertTrue(renderFormattedInlineText("**段落** ".repeat(1000)).text.endsWith("段落 "))
    }
}
