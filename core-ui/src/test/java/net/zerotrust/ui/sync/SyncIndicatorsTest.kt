package net.zerotrust.ui.sync

import net.zerotrust.sync.AutoSyncStatus
import org.junit.Assert.assertEquals
import org.junit.Test

class SyncIndicatorsTest {
    @Test
    fun badgePrecedenceIsBusyThenErrorThenPending() {
        val clean = AutoSyncStatus()
        val dirty = clean.copy(hasPendingLocalChanges = true)
        val failed = dirty.copy(lastAutoSyncError = AutoSyncStatus.REVIEW)
        assertEquals(SyncIndicator.NONE, syncIndicator(clean, false))
        assertEquals(SyncIndicator.PENDING, syncIndicator(dirty, false))
        assertEquals(SyncIndicator.ERROR, syncIndicator(failed, false))
        listOf(clean, dirty, failed).forEach {
            assertEquals(SyncIndicator.SYNCING, syncIndicator(it, true))
        }
    }
}
