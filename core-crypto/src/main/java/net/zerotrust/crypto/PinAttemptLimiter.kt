package net.zerotrust.crypto

import android.content.Context
import android.content.SharedPreferences
import android.os.SystemClock
import android.provider.Settings

/**
 * 抗暴力破解 + 抗强杀 + 抗系统时钟篡改的 PIN 尝试限流器
 * - 指数退避冷却策略：
 *   - 失败 < 5 次：0 秒
 *   - 失败 5..7 次：30 秒
 *   - 失败 8..9 次：300 秒（5 分钟）
 *   - 失败 >= 10 次：1800 秒（30 分钟）
 * - 持久化安全：
 *   - 所有状态更新通过 AttemptStorage.putFailureState / putLockoutAnchor 原子单次 .commit() 同步落盘，杜绝强杀绕过；
 * - 双时钟 + BOOT_COUNT 联动防绕过：
 *   - 同一次开机周期内修改系统时间快进/回拨：单调时钟仍强制走满剩余冷却时长且不无限拉长；
 *   - 结合 Settings.Global.BOOT_COUNT（若可用）精确识别跨重启；
 *   - 重启后冷却已到期 (remaining == 0L) 时原子清零 KEY_LOCKOUT_DURATION_MS，彻底消除“幽灵二次锁定”缺陷。
 */
class PinAttemptLimiter(
    private val storage: AttemptStorage,
    private val wallClockMs: () -> Long = { System.currentTimeMillis() },
    private val elapsedClockMs: () -> Long = { SystemClock.elapsedRealtime() },
    private val bootCountProvider: () -> Int = { UNKNOWN_BOOT_COUNT }
) {
    interface AttemptStorage {
        fun getInt(key: String, defaultValue: Int): Int
        fun getLong(key: String, defaultValue: Long): Long
        fun putInt(key: String, value: Int)
        fun putLong(key: String, value: Long)
        fun clear()

        fun putFailureState(
            failCount: Int,
            lockoutDurationMs: Long,
            startWallMs: Long,
            startElapsedMs: Long,
            bootCount: Int = UNKNOWN_BOOT_COUNT
        ) {
            putInt(KEY_FAIL_COUNT, failCount)
            putLong(KEY_LOCKOUT_DURATION_MS, lockoutDurationMs)
            putLong(KEY_LOCKOUT_START_WALL_MS, startWallMs)
            putLong(KEY_LOCKOUT_START_ELAPSED_MS, startElapsedMs)
            if (bootCount != UNKNOWN_BOOT_COUNT) {
                putInt(KEY_LOCKOUT_BOOT_COUNT, bootCount)
            }
        }

        fun putLockoutAnchor(
            lockoutDurationMs: Long,
            startWallMs: Long,
            startElapsedMs: Long,
            bootCount: Int = UNKNOWN_BOOT_COUNT
        ) {
            putLong(KEY_LOCKOUT_DURATION_MS, lockoutDurationMs)
            putLong(KEY_LOCKOUT_START_WALL_MS, startWallMs)
            putLong(KEY_LOCKOUT_START_ELAPSED_MS, startElapsedMs)
            if (bootCount != UNKNOWN_BOOT_COUNT) {
                putInt(KEY_LOCKOUT_BOOT_COUNT, bootCount)
            }
        }
    }

    class SharedPreferencesAttemptStorage(
        private val prefs: SharedPreferences,
        private val keyPrefix: String = "zt_pin_limiter_"
    ) : AttemptStorage {
        override fun getInt(key: String, defaultValue: Int): Int =
            prefs.getInt("$keyPrefix$key", defaultValue)

        override fun getLong(key: String, defaultValue: Long): Long =
            prefs.getLong("$keyPrefix$key", defaultValue)

        override fun putInt(key: String, value: Int) {
            prefs.edit().putInt("$keyPrefix$key", value).commit()
        }

        override fun putLong(key: String, value: Long) {
            prefs.edit().putLong("$keyPrefix$key", value).commit()
        }

        override fun putFailureState(
            failCount: Int,
            lockoutDurationMs: Long,
            startWallMs: Long,
            startElapsedMs: Long,
            bootCount: Int
        ) {
            val editor = prefs.edit()
                .putInt("${keyPrefix}$KEY_FAIL_COUNT", failCount)
                .putLong("${keyPrefix}$KEY_LOCKOUT_DURATION_MS", lockoutDurationMs)
                .putLong("${keyPrefix}$KEY_LOCKOUT_START_WALL_MS", startWallMs)
                .putLong("${keyPrefix}$KEY_LOCKOUT_START_ELAPSED_MS", startElapsedMs)
            if (bootCount != UNKNOWN_BOOT_COUNT) {
                editor.putInt("${keyPrefix}$KEY_LOCKOUT_BOOT_COUNT", bootCount)
            }
            editor.commit()
        }

        override fun putLockoutAnchor(
            lockoutDurationMs: Long,
            startWallMs: Long,
            startElapsedMs: Long,
            bootCount: Int
        ) {
            val editor = prefs.edit()
                .putLong("${keyPrefix}$KEY_LOCKOUT_DURATION_MS", lockoutDurationMs)
                .putLong("${keyPrefix}$KEY_LOCKOUT_START_WALL_MS", startWallMs)
                .putLong("${keyPrefix}$KEY_LOCKOUT_START_ELAPSED_MS", startElapsedMs)
            if (bootCount != UNKNOWN_BOOT_COUNT) {
                editor.putInt("${keyPrefix}$KEY_LOCKOUT_BOOT_COUNT", bootCount)
            }
            editor.commit()
        }

        override fun clear() {
            prefs.edit()
                .remove("${keyPrefix}$KEY_FAIL_COUNT")
                .remove("${keyPrefix}$KEY_LOCKOUT_DURATION_MS")
                .remove("${keyPrefix}$KEY_LOCKOUT_START_WALL_MS")
                .remove("${keyPrefix}$KEY_LOCKOUT_START_ELAPSED_MS")
                .remove("${keyPrefix}$KEY_LOCKOUT_BOOT_COUNT")
                .commit()
        }
    }

    data class Status(
        val failedAttempts: Int,
        val isLockedOut: Boolean,
        val remainingLockoutMs: Long
    )

    constructor(
        prefs: SharedPreferences,
        keyPrefix: String = "zt_pin_limiter_"
    ) : this(
        storage = SharedPreferencesAttemptStorage(prefs, keyPrefix)
    )

    constructor(
        context: Context,
        prefsName: String = "zt_pin_attempt_limiter",
        keyPrefix: String = "zt_pin_limiter_"
    ) : this(
        storage = SharedPreferencesAttemptStorage(
            context.applicationContext.getSharedPreferences(prefsName, Context.MODE_PRIVATE),
            keyPrefix
        ),
        bootCountProvider = { readAndroidBootCount(context.applicationContext) }
    )

    @Synchronized
    fun getFailedAttempts(): Int = storage.getInt(KEY_FAIL_COUNT, 0).coerceAtLeast(0)

    @Synchronized
    fun isLockedOut(): Boolean = getRemainingLockoutMs() > 0L

    @Synchronized
    fun getStatus(): Status {
        val remaining = getRemainingLockoutMs()
        return Status(
            failedAttempts = getFailedAttempts(),
            isLockedOut = remaining > 0L,
            remainingLockoutMs = remaining
        )
    }

    @Synchronized
    fun getRemainingLockoutMs(): Long {
        val durationMs = storage.getLong(KEY_LOCKOUT_DURATION_MS, 0L)
        if (durationMs <= 0L) return 0L

        val startWallMs = storage.getLong(KEY_LOCKOUT_START_WALL_MS, 0L)
        val startElapsedMs = storage.getLong(KEY_LOCKOUT_START_ELAPSED_MS, -1L)
        val savedBootCount = storage.getInt(KEY_LOCKOUT_BOOT_COUNT, UNKNOWN_BOOT_COUNT)
        val nowWallMs = wallClockMs()
        val nowElapsedMs = elapsedClockMs()
        val currentBootCount = bootCountProvider()

        val bootChanged = savedBootCount != UNKNOWN_BOOT_COUNT &&
            currentBootCount != UNKNOWN_BOOT_COUNT &&
            currentBootCount != savedBootCount
        val sameBoot = !bootChanged && startElapsedMs >= 0L && nowElapsedMs >= startElapsedMs

        // 情况 A：处于同一次开机周期内（单调时钟有效）
        if (sameBoot) {
            val monoElapsed = nowElapsedMs - startElapsedMs
            val monoRemaining = (durationMs - monoElapsed).coerceAtLeast(0L)
            val remaining = if (nowWallMs >= startWallMs) {
                val wallElapsed = nowWallMs - startWallMs
                val wallRemaining = (durationMs - wallElapsed).coerceAtLeast(0L)
                // 取两者较大值并受 durationMs 封顶：快进系统时钟无法绕过 monoRemaining
                maxOf(monoRemaining, wallRemaining).coerceAtMost(durationMs)
            } else {
                // 系统时间被回拨：信任同开机周期的单调时钟，既阻止绕过也不造成永久锁死
                monoRemaining.coerceAtMost(durationMs)
            }
            if (remaining == 0L) {
                storage.putLockoutAnchor(0L, 0L, -1L, currentBootCount)
            }
            return remaining
        }

        // 情况 B：设备已重启（BOOT_COUNT 变更或 nowElapsedMs < startElapsedMs），回退至受上界保护的 Wall Clock
        val bootCountRolledBack = savedBootCount != UNKNOWN_BOOT_COUNT &&
            currentBootCount != UNKNOWN_BOOT_COUNT &&
            currentBootCount < savedBootCount
        return if (nowWallMs < startWallMs || bootCountRolledBack) {
            // 跨重启且检测到时钟或开机计数回拨：按当前 durationMs 重新锚定双时钟（有界惩罚，防绕过且防永久锁死）
            storage.putLockoutAnchor(durationMs, nowWallMs, nowElapsedMs, currentBootCount)
            durationMs
        } else {
            val wallElapsed = nowWallMs - startWallMs
            val remaining = (durationMs - wallElapsed).coerceAtLeast(0L).coerceAtMost(durationMs)
            if (remaining > 0L) {
                // 重新锚定到新开机周期的单调时钟，避免后续被快进绕过
                storage.putLockoutAnchor(remaining, nowWallMs, nowElapsedMs, currentBootCount)
            } else {
                // 冷却已到期：必须显式清零 KEY_LOCKOUT_DURATION_MS，彻底防止 uptime 超过旧锚点后发生幽灵二次锁定
                storage.putLockoutAnchor(0L, 0L, -1L, currentBootCount)
            }
            remaining
        }
    }

    @Synchronized
    fun recordFailure(): Status {
        val nextCount = getFailedAttempts() + 1
        val cooldownMs = computeCooldownMs(nextCount)
        val nowWall = wallClockMs()
        val nowElapsed = elapsedClockMs()
        val currentBoot = bootCountProvider()

        storage.putFailureState(
            failCount = nextCount,
            lockoutDurationMs = cooldownMs,
            startWallMs = nowWall,
            startElapsedMs = nowElapsed,
            bootCount = currentBoot
        )

        return Status(
            failedAttempts = nextCount,
            isLockedOut = cooldownMs > 0L,
            remainingLockoutMs = cooldownMs
        )
    }

    @Synchronized
    fun recordSuccess() {
        storage.clear()
    }

    companion object {
        internal const val KEY_FAIL_COUNT = "fail_count"
        internal const val KEY_LOCKOUT_DURATION_MS = "lockout_duration_ms"
        internal const val KEY_LOCKOUT_START_WALL_MS = "lockout_start_wall_ms"
        internal const val KEY_LOCKOUT_START_ELAPSED_MS = "lockout_start_elapsed_ms"
        internal const val KEY_LOCKOUT_BOOT_COUNT = "lockout_boot_count"
        const val UNKNOWN_BOOT_COUNT = -1

        const val COOLDOWN_TIER_1_MS = 30_000L
        const val COOLDOWN_TIER_2_MS = 300_000L
        const val COOLDOWN_TIER_3_MS = 1_800_000L

        fun computeCooldownMs(failureCount: Int): Long = when {
            failureCount < 5 -> 0L
            failureCount in 5..7 -> COOLDOWN_TIER_1_MS
            failureCount in 8..9 -> COOLDOWN_TIER_2_MS
            else -> COOLDOWN_TIER_3_MS
        }

        private fun readAndroidBootCount(context: Context): Int {
            return try {
                Settings.Global.getInt(
                    context.contentResolver,
                    Settings.Global.BOOT_COUNT,
                    UNKNOWN_BOOT_COUNT
                )
            } catch (_: Throwable) {
                UNKNOWN_BOOT_COUNT
            }
        }
    }
}
