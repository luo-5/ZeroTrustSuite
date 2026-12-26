package net.zerotrust.notes

/**
 * 历史早期版本内置演示便签迁移清理器（独立抽离，避免污染核心加密存储库）
 */
object LegacyDemoCleaner {

    fun isBuiltInDemoNote(note: SecureNote): Boolean {
        if (note.attachments.isNotEmpty()) return false
        val t = note.title.trim()
        val c = note.content
        return (t == "待办事项清单" && note.checklistItems.any { it.text.contains("点按顶栏太阳图标") }) ||
            (t == "东京节点与 2FA 备用恢复码" && c.contains("8492-1039-5581")) ||
            (t == "冷钱包助记词备份" && c.contains("abandon ability able")) ||
            (t == "设计备忘与灵感" && c.contains("Google Material You")) ||
            t.contains("欢迎使用 Google Keep 风格安全记事本") ||
            (t.contains("服务器与 2FA 备用恢复码") && c.contains("8492-1039-5581")) ||
            (t.contains("私密助记词保险箱") && c.contains("abandon ability able")) ||
            t.contains("灵感与色彩卡片") ||
            (t == "欢迎使用零知识安全记事本" && c.contains("Argon2id + AES-256-GCM")) ||
            t == "Helio-G85-SpeedTest" ||
            (t == "未命名机密笔记" && c.contains("示例指令"))
    }
}

