package net.zerotrust.notes.ui

import java.util.concurrent.atomic.AtomicLong

/**
 * 记事本会话代际围栏：每次锁屏自增代际号，拦截跨锁定边界延迟返回写入 UI 状态的异步协程。
 */
internal class NotesSessionGuard {
    private val generation = AtomicLong(1L)

    fun current(): Long = generation.get()

    fun invalidateOnLock(): Long = generation.incrementAndGet()

    fun isActive(capturedGeneration: Long, isVaultLocked: () -> Boolean): Boolean =
        !isVaultLocked() && generation.get() == capturedGeneration
}
