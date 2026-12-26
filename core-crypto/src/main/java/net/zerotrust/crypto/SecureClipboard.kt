package net.zerotrust.crypto

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import android.os.SystemClock
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Arrays

/**
 * 敏感剪贴板保护管理器
 * 1. API 24+ (minSdk=26 全版本) 统一设置 EXTRA_IS_SENSITIVE ("android.content.extra.IS_SENSITIVE"=true)，
 *    防止输入法与系统剪贴板历史记录采集敏感凭据。
 * 2. 进程级 32 字节随机盐 + SHA-256 摘要比对：单例内存与延迟协程中绝不保留明文 String，临时 UTF-8 缓冲立即抹零。
 * 3. 使用 clipLock + 单调递增 clipGeneration 消除并发竞争，并同步克隆 expectedSaltedSha256 杜绝多线程抹零竞态。
 * 4. 结合 SystemClock.elapsedRealtime() 记录绝对到期截止时间，在恢复前台/焦点时即使熄屏 Doze 暂停了协程 delay，
 *    也能第一时间核对并清除过期敏感剪贴板。
 */
object SecureClipboard {
    private class TrackedClipState(
        val expectedSaltedSha256: ByteArray,
        val marker: String,
        val clipLabel: String,
        val expectedDescTimestamp: Long,
        val generation: Long,
        val deadlineElapsedMs: Long,
        var awaitingDeferredForegroundWipe: Boolean = false
    ) {
        fun wipe() {
            Arrays.fill(expectedSaltedSha256, 0.toByte())
        }
    }

    private const val EXTRA_IS_SENSITIVE_KEY = "android.content.extra.IS_SENSITIVE"
    private const val TIMESTAMP_MATCH_TOLERANCE_MS = 1500L
    private const val EXTRA_MARKER = "net.zerotrust.clip.MARKER"
    private var pendingMarker: String? = null
    private val processSalt: ByteArray = ByteArray(32).also { SecureRandom().nextBytes(it) }
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private val clipLock = Any()
    private var activeClearJob: Job? = null
    private var clipGeneration: Long = 0L
    private var trackedClip: TrackedClipState? = null

    @Volatile
    internal var elapsedClockMs: () -> Long = { SystemClock.elapsedRealtime() }

    fun copySensitiveText(
        context: Context,
        label: String,
        sensitiveText: String,
        autoClearSeconds: Int = 30
    ) {
        val appContext = context.applicationContext
        val clipboard = appContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        val marker = java.util.UUID.randomUUID().toString()
        val clip = ClipData.newPlainText(label, sensitiveText)

        // API 24+ (覆盖 minSdk=26 全部版本) 统一设置敏感剪贴板标记，供 Android 13+ 系统及 Android 10-12 输入法识别
        clip.description.extras = PersistableBundle().apply {
            putBoolean(EXTRA_IS_SENSITIVE_KEY, true)
            putString(EXTRA_MARKER, marker)
        }

        clipboard.setPrimaryClip(clip)
        val expectedDescTimestamp = try {
            clipboard.primaryClipDescription?.timestamp ?: 0L
        } catch (_: Exception) {
            0L
        }

        val expectedDigest = if (autoClearSeconds > 0) {
            computeSaltedSha256(sensitiveText)
        } else {
            null
        }

        synchronized(clipLock) {
            pendingMarker = null
            val myGen = ++clipGeneration
            activeClearJob?.cancel()
            trackedClip?.wipe()
            trackedClip = null

            if (autoClearSeconds > 0 && expectedDigest != null) {
                val deadlineMs = elapsedClockMs() + autoClearSeconds * 1000L
                trackedClip = TrackedClipState(
                    expectedSaltedSha256 = expectedDigest,
                    marker = marker,
                    clipLabel = label,
                    expectedDescTimestamp = expectedDescTimestamp,
                    generation = myGen,
                    deadlineElapsedMs = deadlineMs
                )
                activeClearJob = scope.launch {
                    delay(autoClearSeconds * 1000L)
                    clearIfMatching(clipboard, myGen)
                }
            } else {
                activeClearJob = null
            }
        }
    }

    /**
     * 当 Activity 回到前台或获得窗口焦点时调用：
     * - 若后台倒计时已到期但受 Android 10+ 限制被推迟，或熄屏 Doze 暂停了协程 delay 但 elapsedRealtime() 已超时，
     *   均在此立即用克隆加盐摘要执行精确比对并清除剪贴板。
     */
    fun flushPendingWipeIfMatching(context: Context) {
        flushMarker(context)
        val nowElapsed = elapsedClockMs()
        val snapshot = synchronized(clipLock) {
            val current = trackedClip ?: return
            if (current.generation != clipGeneration) {
                current.wipe()
                trackedClip = null
                return
            }
            val expiredByElapsedClock = nowElapsed >= current.deadlineElapsedMs
            if (!current.awaitingDeferredForegroundWipe && !expiredByElapsedClock) {
                return
            }
            if (expiredByElapsedClock) {
                activeClearJob?.cancel()
                activeClearJob = null
            }
            Pair(current.generation, current.expectedSaltedSha256.clone())
        }

        val (gen, expectedDigestCopy) = snapshot
        val clipboard = context.applicationContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        if (clipboard == null) {
            Arrays.fill(expectedDigestCopy, 0.toByte())
            return
        }

        try {
            val currentClip = try {
                clipboard.primaryClip
            } catch (_: SecurityException) {
                null
            }
            if (currentClip != null) {
                synchronized(clipLock) {
                    if (trackedClip?.generation == gen) {
                        trackedClip?.wipe()
                        trackedClip = null
                    }
                }
                if (currentClip.itemCount > 0) {
                    val currentText = currentClip.getItemAt(0)?.text
                    if (currentText != null && matchesSaltedDigest(currentText, expectedDigestCopy)) {
                        wipeClipboard(clipboard)
                    }
                }
            } else {
                synchronized(clipLock) {
                    if (trackedClip?.generation == gen) {
                        trackedClip?.awaitingDeferredForegroundWipe = true
                    }
                }
            }
        } catch (_: Exception) {
        } finally {
            Arrays.fill(expectedDigestCopy, 0.toByte())
        }
    }

    /** On lock, defer only a random clip identifier if Android temporarily hides the clipboard. */
    fun clearOnLock(context: Context) {
        synchronized(clipLock) {
            val current = trackedClip ?: return
            ++clipGeneration
            activeClearJob?.cancel()
            activeClearJob = null
            pendingMarker = current.marker
            current.wipe()
            trackedClip = null
        }
        flushMarker(context)
    }

    private fun flushMarker(context: Context) {
        val marker = synchronized(clipLock) { pendingMarker } ?: return
        try {
            val clipboard = context.applicationContext.getSystemService(Context.CLIPBOARD_SERVICE)
                as? ClipboardManager ?: return
            val description = clipboard.primaryClipDescription ?: return
            synchronized(clipLock) {
                if (marker != pendingMarker) return
                if (marker == description.extras?.getString(EXTRA_MARKER)) wipeClipboard(clipboard)
                pendingMarker = null
            }
        } catch (_: SecurityException) {
            // Retry on foreground focus without retaining the clip digest.
        }
    }

    private fun clearIfMatching(clipboard: ClipboardManager, generation: Long) {
        val snapshot = synchronized(clipLock) {
            val current = trackedClip ?: return
            if (generation != clipGeneration || current.generation != generation) return
            Triple(
                current.expectedSaltedSha256.clone(),
                current.clipLabel,
                current.expectedDescTimestamp
            )
        }
        val (expectedDigestCopy, expectedLabel, expectedDescTimestamp) = snapshot

        try {
            val currentClip = try {
                clipboard.primaryClip
            } catch (_: SecurityException) {
                null
            }

            if (currentClip != null) {
                synchronized(clipLock) {
                    if (trackedClip?.generation == generation) {
                        trackedClip?.wipe()
                        trackedClip = null
                    }
                }
                if (currentClip.itemCount > 0) {
                    val currentText = currentClip.getItemAt(0)?.text
                    if (currentText != null && matchesSaltedDigest(currentText, expectedDigestCopy)) {
                        wipeClipboard(clipboard)
                    }
                }
                return
            }

            val desc = try {
                clipboard.primaryClipDescription
            } catch (_: Exception) {
                null
            }
            if (desc != null) {
                val labelMatches = desc.label?.toString() == expectedLabel
                val tsMatches = expectedDescTimestamp <= 0L || desc.timestamp <= 0L ||
                    kotlin.math.abs(desc.timestamp - expectedDescTimestamp) <= TIMESTAMP_MATCH_TOLERANCE_MS
                synchronized(clipLock) {
                    if (trackedClip?.generation == generation) {
                        trackedClip?.wipe()
                        trackedClip = null
                    }
                }
                if (labelMatches && tsMatches) {
                    wipeClipboard(clipboard)
                }
            } else {
                // Android 10+ 后台完全屏蔽剪贴板读取时，保留摘要待前台获焦后用加盐摘要精确核对清理
                synchronized(clipLock) {
                    if (trackedClip?.generation == generation && generation == clipGeneration) {
                        trackedClip?.awaitingDeferredForegroundWipe = true
                    }
                }
            }
        } catch (_: Exception) {
        } finally {
            Arrays.fill(expectedDigestCopy, 0.toByte())
        }
    }

    internal fun computeSaltedSha256(text: CharSequence): ByteArray {
        val chars = CharArray(text.length) { idx -> text[idx] }
        var utf8Bytes: ByteArray? = null
        return try {
            utf8Bytes = CharUtils.charsToUtf8Bytes(chars)
            val md = MessageDigest.getInstance("SHA-256")
            md.update(processSalt)
            md.update(utf8Bytes)
            md.digest()
        } finally {
            Arrays.fill(chars, '\u0000')
            if (utf8Bytes != null) Arrays.fill(utf8Bytes, 0.toByte())
        }
    }

    internal fun matchesSaltedDigest(candidate: CharSequence, expectedSaltedSha256: ByteArray): Boolean {
        val candidateDigest = computeSaltedSha256(candidate)
        return try {
            MessageDigest.isEqual(candidateDigest, expectedSaltedSha256)
        } finally {
            Arrays.fill(candidateDigest, 0.toByte())
        }
    }

    internal fun isDeadlineExpiredForTest(nowElapsedMs: Long): Boolean = synchronized(clipLock) {
        val current = trackedClip ?: return@synchronized false
        nowElapsedMs >= current.deadlineElapsedMs
    }

    private fun wipeClipboard(clipboard: ClipboardManager) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            clipboard.clearPrimaryClip()
        } else {
            clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
        }
    }
}
