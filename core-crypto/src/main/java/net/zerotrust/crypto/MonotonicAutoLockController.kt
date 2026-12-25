package net.zerotrust.crypto

import android.os.SystemClock

enum class LockTimeoutOption(val timeoutMs: Long, val label: String) {
    IMMEDIATE(0L, "切后台立即锁定"),
    SECONDS_30(30_000L, "30 秒"),
    MINUTE_1(60_000L, "1 分钟"),
    MINUTES_5(300_000L, "5 分钟");

    companion object {
        fun fromTimeoutMs(timeoutMs: Long): LockTimeoutOption {
            return entries.firstOrNull { it.timeoutMs == timeoutMs } ?: MINUTE_1
        }
    }
}

/**
 * 基于单调时钟 (SystemClock.elapsedRealtime) 的后台超时自动锁定控制器
 * - 不受用户手动调整系统时间影响，杜绝通过调慢时钟绕过后台自动锁定；
 * - 正确忽略配置变更重建（如旋转屏幕 / 深浅主题切换触发的 onStop -> onStart），避免误锁。
 */
class MonotonicAutoLockController(
    initialTimeout: LockTimeoutOption = LockTimeoutOption.MINUTE_1,
    private val elapsedClockMs: () -> Long = { SystemClock.elapsedRealtime() }
) {
    @Volatile
    var timeoutOption: LockTimeoutOption = initialTimeout

    @Volatile
    private var backgroundElapsedMs: Long = NOT_BACKGROUNDED

    fun onBackgrounded(isChangingConfigurations: Boolean = false) {
        if (isChangingConfigurations) return
        if (backgroundElapsedMs == NOT_BACKGROUNDED) {
            backgroundElapsedMs = elapsedClockMs()
        }
    }

    /**
     * 应用回到前台时判定是否应触发自动锁定，并自动重置后台锚点。
     */
    fun shouldLockOnForeground(isChangingConfigurations: Boolean = false): Boolean {
        if (isChangingConfigurations) return false
        val start = backgroundElapsedMs
        backgroundElapsedMs = NOT_BACKGROUNDED
        if (start == NOT_BACKGROUNDED) return false

        val elapsed = elapsedClockMs() - start
        if (elapsed < 0L) return true
        return if (timeoutOption == LockTimeoutOption.IMMEDIATE) {
            true
        } else {
            elapsed >= timeoutOption.timeoutMs
        }
    }

    /**
     * 便捷回调封装：若达到锁定阈值则立即执行 onLockRequired 并返回 true
     */
    fun onForegrounded(
        isChangingConfigurations: Boolean = false,
        onLockRequired: () -> Unit
    ): Boolean {
        val shouldLock = shouldLockOnForeground(isChangingConfigurations)
        if (shouldLock) {
            onLockRequired()
        }
        return shouldLock
    }

    fun isBackgrounded(): Boolean = backgroundElapsedMs != NOT_BACKGROUNDED

    fun reset() {
        backgroundElapsedMs = NOT_BACKGROUNDED
    }

    companion object {
        private const val NOT_BACKGROUNDED = -1L
    }
}
