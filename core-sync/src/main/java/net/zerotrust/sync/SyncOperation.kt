package net.zerotrust.sync

import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.launch

/** Main-thread owner of the single sync/import operation for an unlocked vault. */
class SyncOperation(private val scope: CoroutineScope, private val onFailure: () -> Unit) {
    private var active: Job? = null

    fun launch(block: suspend CoroutineScope.() -> Unit): Boolean {
        if (active?.isActive == true) return false
        val job = scope.launch(start = CoroutineStart.LAZY) {
            try {
                block()
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                ensureActive()
                onFailure()
            }
        }
        active = job
        return job.start()
    }

    suspend fun runAutomatic(block: suspend () -> AutoSyncResult): AutoSyncResult {
        if (active?.isActive == true) return AutoSyncResult.BUSY
        val job = currentCoroutineContext()[Job]
        active = job
        return try {
            block()
        } finally {
            if (active === job) active = null
        }
    }

    fun cancel() {
        active?.cancel()
        active = null
    }
}
