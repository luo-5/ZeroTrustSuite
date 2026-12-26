package net.zerotrust.sync

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AutoSyncCoordinatorTest {
    private class Network : SyncNetworkMonitor {
        var state = SyncNetwork(true, wifi = true)
        private var listener: (() -> Unit)? = null
        val watching: Boolean get() = listener != null

        override fun current() = state
        override fun subscribe(changed: () -> Unit): () -> Unit {
            check(listener == null)
            listener = changed
            return { listener = null }
        }

        fun switch(next: SyncNetwork) {
            state = next
            listener?.invoke()
        }
    }

    /** Explicit gates give deterministic timer and mid-upload interleavings. */
    private class Harness(initial: AutoSyncStatus = AutoSyncStatus(AutoSyncPolicy.ANY_NETWORK)) : AutoCloseable {
        val network = Network()
        private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
        val timers = mutableListOf<CompletableDeferred<Unit>>()
        var unlocked = true
        var persisted = initial
        var attempts = 0
        var action: suspend () -> AutoSyncResult = { AutoSyncResult.SYNCED }
        val sync = AutoSyncCoordinator(scope, initial, { persisted = it }, network, { unlocked }, {
            attempts++
            action()
        }) {
            check(it == 15_000L)
            val timer = CompletableDeferred<Unit>()
            timers.add(timer)
            timer.await()
        }

        init {
            sync.foreground(true)
            sync.sessionReady(true)
        }

        fun edit() = sync.markLocalChange()
        fun fire() { timers.last().complete(Unit) }
        fun fireAll() = timers.toList().forEach { it.complete(Unit) }

        override fun close() {
            sync.close()
            scope.cancel()
        }
    }

    @Test
    fun defaultOffPersistsPendingWithoutWatchingOrNetworking() {
        Harness(AutoSyncStatus()).use { h ->
            h.edit()
            assertTrue(h.timers.isEmpty())
            assertTrue(h.persisted.hasPendingLocalChanges)
            assertFalse(h.network.watching)
            assertEquals(AutoSyncPolicy.OFF, h.persisted.policy)
            Harness(h.persisted).use { restored ->
                assertTrue(restored.sync.status.value.hasPendingLocalChanges)
                restored.sync.setPolicy(AutoSyncPolicy.WIFI_ONLY)
                restored.fire()
                assertEquals(1, restored.attempts)
                assertFalse(restored.persisted.hasPendingLocalChanges)
            }
        }
    }

    @Test
    fun coalescesBurstAndUnsubscribesWhenClean() {
        Harness().use { h ->
            repeat(12) { h.edit() }
            h.timers.dropLast(1).forEach { it.complete(Unit) }
            assertEquals(0, h.attempts)
            assertTrue(h.network.watching)
            h.fire()
            assertEquals(1, h.attempts)
            assertFalse(h.persisted.hasPendingLocalChanges)
            assertFalse(h.network.watching)
        }
    }

    @Test
    fun lockBackgroundOrClearCancelsTimersAndLateCompletion() {
        Harness().use { h ->
            h.edit()
            h.unlocked = false
            h.sync.sessionReady(false)
            h.fireAll()
            assertFalse(h.network.watching)
            assertTrue(h.persisted.hasPendingLocalChanges)
            h.unlocked = true
            h.sync.sessionReady(true)
            h.sync.foreground(false)
            h.fireAll()
            assertEquals(0, h.attempts)
            h.sync.foreground(true)
            h.sync.close()
            h.fireAll()
            assertEquals(0, h.attempts)
        }
    }

    @Test
    fun rechecksRealVaultLockAtTimerBoundary() {
        Harness().use { h ->
            h.edit()
            h.unlocked = false
            h.fire()
            assertEquals(0, h.attempts)
            assertFalse(h.network.watching)
            assertTrue(h.persisted.hasPendingLocalChanges)
        }
    }

    @Test
    fun inFlightRequestIsCancelledOnLockAndOnNetworkDowngrade() {
        for (lock in listOf(true, false)) Harness(AutoSyncStatus(AutoSyncPolicy.WIFI_ONLY)).use { h ->
            var finalized = false
            h.action = {
                try { awaitCancellation() } finally { finalized = true }
            }
            h.edit()
            h.fire()
            assertEquals(1, h.attempts)
            assertFalse(finalized)
            if (lock) h.sync.sessionReady(false) else h.network.switch(SyncNetwork(true))
            assertTrue(finalized)
            assertTrue(h.persisted.hasPendingLocalChanges)
            assertNull(h.persisted.lastAutoSyncError)
        }
    }

    @Test
    fun policiesGateWifiUnmeteredAndOfflineAndRespondToReconnect() {
        val wifi = SyncNetwork(true, wifi = true)
        val unmetered = SyncNetwork(true, unmetered = true)
        val cell = SyncNetwork(true)
        for (policy in AutoSyncPolicy.entries) assertFalse(policy.allows(SyncNetwork(false, true, true)))
        assertFalse(AutoSyncPolicy.OFF.allows(wifi))
        assertTrue(AutoSyncPolicy.WIFI_ONLY.allows(unmetered))
        assertFalse(AutoSyncPolicy.WIFI_ONLY.allows(cell))
        assertTrue(AutoSyncPolicy.ANY_NETWORK.allows(cell))
        Harness(AutoSyncStatus(AutoSyncPolicy.WIFI_ONLY)).use { h ->
            h.network.switch(cell)
            h.edit()
            assertTrue(h.timers.isEmpty())
            h.network.switch(wifi)
            h.network.switch(cell)
            h.fireAll()
            assertEquals(0, h.attempts)
            h.network.switch(unmetered)
            h.fire()
            assertEquals(1, h.attempts)
        }
    }

    @Test
    fun failurePausesAcrossRestartsUntilNewEditOrManualRetry() = runBlocking {
        Harness().use { h ->
            h.action = { error("private server detail") }
            h.edit()
            h.fire()
            assertEquals(AutoSyncStatus.FAILED, h.persisted.lastAutoSyncError)
            assertFalse(h.persisted.toString().contains("private"))
            repeat(4) {
                h.sync.foreground(false)
                h.sync.foreground(true)
                h.fireAll()
            }
            assertEquals(1, h.attempts)
            Harness(h.persisted).use { reopened ->
                assertTrue(reopened.timers.isEmpty())
                reopened.action = { AutoSyncResult.REVIEW }
                reopened.edit()
                reopened.fire()
                assertEquals(AutoSyncStatus.REVIEW, reopened.persisted.lastAutoSyncError)
                assertTrue(reopened.persisted.hasPendingLocalChanges)
                reopened.sync.manualSync({ Unit }) { AutoSyncResult.SYNCED }
                assertNull(reopened.persisted.lastAutoSyncError)
                assertFalse(reopened.persisted.hasPendingLocalChanges)
            }
        }
    }

    @Test
    fun editDuringUploadRequiresAnotherQuietInterval() {
        Harness().use { h ->
            val response = CompletableDeferred<AutoSyncResult>()
            h.action = { response.await() }
            h.edit()
            h.fire()
            h.edit()
            assertEquals(1, h.attempts)
            response.complete(AutoSyncResult.SYNCED)
            assertTrue(h.persisted.hasPendingLocalChanges)
            assertEquals(2, h.timers.size)
            h.fire()
            assertEquals(2, h.attempts)
            assertFalse(h.persisted.hasPendingLocalChanges)
        }
    }

    @Test
    fun manualSyncDoesNotClearLaterEditsOrTreatFailedPushAsClean() = runBlocking {
        Harness().use { h ->
            h.sync.manualSync({ Unit }) { AutoSyncResult.UPLOAD_FAILED }
            assertTrue(h.persisted.hasPendingLocalChanges)
            assertEquals(AutoSyncStatus.FAILED, h.persisted.lastAutoSyncError)
            h.sync.manualSync({ h.edit() }) { AutoSyncResult.SYNCED }
            assertTrue(h.persisted.hasPendingLocalChanges)
            h.fireAll()
            assertFalse(h.persisted.hasPendingLocalChanges)
        }
    }

    @Test
    fun changingTheDestinationAndTurningOffDuringDebounceAreSafe() {
        Harness().use { h ->
            h.edit()
            h.sync.contextChanged()
            h.sync.setPolicy(AutoSyncPolicy.OFF)
            h.fireAll()
            assertEquals(0, h.attempts)
            assertTrue(h.persisted.hasPendingLocalChanges)
            h.sync.setPolicy(AutoSyncPolicy.ANY_NETWORK)
            h.fire()
            assertEquals(1, h.attempts)
        }
    }
}
