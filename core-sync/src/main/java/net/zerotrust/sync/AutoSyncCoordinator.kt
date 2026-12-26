package net.zerotrust.sync

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

enum class AutoSyncPolicy {
    OFF, WIFI_ONLY, ANY_NETWORK;

    fun allows(network: SyncNetwork): Boolean = network.online && when (this) {
        OFF -> false
        WIFI_ONLY -> network.wifi || network.unmetered
        ANY_NETWORK -> true
    }
}

data class SyncNetwork(val online: Boolean, val wifi: Boolean = false, val unmetered: Boolean = false)

data class AutoSyncStatus(
    val policy: AutoSyncPolicy = AutoSyncPolicy.OFF,
    val hasPendingLocalChanges: Boolean = false,
    val lastAutoSyncError: String? = null
) {
    companion object {
        const val FAILED = "未能完成同步。下次编辑后重试，也可手动同步。"
        const val REVIEW = "存在需要确认的变更，请手动同步并核对。"
    }
}

enum class AutoSyncResult { SYNCED, FAILED, UPLOAD_FAILED, REVIEW, BUSY }

internal interface SyncNetworkMonitor {
    fun current(): SyncNetwork
    fun subscribe(changed: () -> Unit): () -> Unit
}

/**
 * One foreground ViewModel owns the entire coordinator. Only markLocalChange may be called
 * on a disk writer thread. Data, keys, passwords and backend error messages never enter it.
 */
class AutoSyncCoordinator internal constructor(
    private val scope: CoroutineScope,
    initial: AutoSyncStatus,
    private val persist: (AutoSyncStatus) -> Unit,
    private val monitor: SyncNetworkMonitor,
    private val unlocked: () -> Boolean,
    private val attempt: suspend () -> AutoSyncResult,
    private val pause: suspend (Long) -> Unit = { delay(it) }
) {
    private val mutable = MutableStateFlow(initial)
    val status = mutable.asStateFlow()
    @Volatile private var revision = 0L
    private var foreground = false
    private var ready = false
    private var disposed = false
    private var manual = false
    private var unsubscribe: (() -> Unit)? = null
    private var allowed = false
    private var timer: Job? = null
    private var running: Job? = null

    @Synchronized
    private fun save(value: AutoSyncStatus) {
        if (value == mutable.value) return
        mutable.value = value
        persist(value)
    }

    fun markLocalChange() {
        synchronized(this) {
            revision++
            save(mutable.value.copy(hasPendingLocalChanges = true, lastAutoSyncError = null))
        }
        scope.launch { schedule() }
    }

    fun setPolicy(policy: AutoSyncPolicy) {
        if (disposed || !unlocked() || mutable.value.policy == policy) return
        stop()
        synchronized(this) { save(mutable.value.copy(policy = policy)) }
        schedule()
    }

    fun foreground(value: Boolean) {
        foreground = value
        schedule()
    }

    fun sessionReady(value: Boolean) {
        ready = value
        schedule()
    }

    fun contextChanged() {
        stop()
        // A new key or destination has no confirmed copy of this vault.
        markLocalChange()
    }

    fun close() {
        disposed = true
        stop()
    }

    private fun eligible(): Boolean = !disposed && ready && foreground && unlocked() && !manual &&
        mutable.value.let { it.policy != AutoSyncPolicy.OFF && it.hasPendingLocalChanges && it.lastAutoSyncError == null }

    private fun stop() {
        timer?.cancel()
        timer = null
        running?.cancel()
        unsubscribe?.invoke()
        unsubscribe = null
        allowed = false
    }

    private fun schedule() {
        if (!eligible()) {
            stop()
            return
        }
        if (unsubscribe == null) {
            unsubscribe = monitor.subscribe {
                scope.launch {
                    if (eligible() && allowed != mutable.value.policy.allows(monitor.current())) schedule()
                }
            }
        }
        allowed = mutable.value.policy.allows(monitor.current())
        timer?.cancel()
        timer = null
        if (!allowed) {
            running?.cancel()
            return
        }
        // Never cancel an in-flight upload just because another edit was saved.
        if (running != null) return
        val expected = revision
        val job = scope.launch(start = CoroutineStart.LAZY) {
            pause(DEBOUNCE_MS)
            ensureActive()
            if (revision != expected || !eligible() || !mutable.value.policy.allows(monitor.current())) {
                schedule()
                return@launch
            }
            timer = null
            running = currentCoroutineContext()[Job]
            try {
                val result = try {
                    attempt()
                } catch (cancel: CancellationException) {
                    throw cancel
                } catch (_: Exception) {
                    AutoSyncResult.FAILED
                }
                ensureActive()
                if (eligible()) acknowledge(expected, result)
            } finally {
                running = null
                schedule()
            }
        }
        timer = job
        job.start()
    }

    suspend fun <T> manualSync(block: suspend () -> T, classify: (T) -> AutoSyncResult): T {
        val expected = revision
        manual = true
        stop()
        try {
            val outcome = block()
            currentCoroutineContext().ensureActive()
            acknowledge(expected, classify(outcome))
            return outcome
        } catch (cancel: CancellationException) {
            throw cancel
        } catch (failure: Exception) {
            currentCoroutineContext().ensureActive()
            acknowledge(expected, AutoSyncResult.FAILED)
            throw failure
        } finally {
            manual = false
            schedule()
        }
    }

    @Synchronized
    private fun acknowledge(expected: Long, result: AutoSyncResult) {
        if (revision != expected || disposed) return
        val before = mutable.value
        when (result) {
            AutoSyncResult.BUSY -> return
            AutoSyncResult.SYNCED -> save(before.copy(hasPendingLocalChanges = false, lastAutoSyncError = null))
            AutoSyncResult.REVIEW -> save(before.copy(hasPendingLocalChanges = true, lastAutoSyncError = AutoSyncStatus.REVIEW))
            AutoSyncResult.UPLOAD_FAILED, AutoSyncResult.FAILED -> {
                if (before.hasPendingLocalChanges || result == AutoSyncResult.UPLOAD_FAILED) {
                    save(before.copy(hasPendingLocalChanges = true, lastAutoSyncError = AutoSyncStatus.FAILED))
                }
            }
        }
    }

    companion object {
        const val DEBOUNCE_MS = 15_000L
    }
}
