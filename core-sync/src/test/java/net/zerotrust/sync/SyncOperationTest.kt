package net.zerotrust.sync

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.yield
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SyncOperationTest {
    @Test
    fun changingSessionCancelsInFlightSyncAndAllowsFreshWork() = runBlocking {
        val gate = CompletableDeferred<Unit>()
        val events = mutableListOf<String>()
        val operation = SyncOperation(this) { events.add("error") }
        assertTrue(operation.launch {
            try {
                gate.await()
                events.add("old")
            } finally {
                events.add("cleared")
            }
        })
        yield()
        assertFalse(operation.launch { events.add("duplicate") })
        operation.cancel()
        gate.complete(Unit)
        assertTrue(operation.launch { events.add("fresh") })
        yield()
        assertEquals(listOf("cleared", "fresh"), events)
    }

    @Test
    fun snapshotFailureStopsBusyStateAndDoesNotPreventRetry() = runBlocking {
        var failures = 0
        val operation = SyncOperation(this) { failures++ }
        operation.launch { error("disk full") }
        yield()
        assertEquals(1, failures)
        assertTrue(operation.launch { })
    }
}
