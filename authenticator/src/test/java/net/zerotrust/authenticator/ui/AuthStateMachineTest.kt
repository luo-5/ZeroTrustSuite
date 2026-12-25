package net.zerotrust.authenticator.ui

import net.zerotrust.authenticator.TotpAccount
import net.zerotrust.authenticator.sync.AuthSyncCoordinator
import net.zerotrust.authenticator.sync.PullMergePlanner
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AuthStateMachineTest {

    @Test
    fun routeAndSheetTransitions_enforceMutualExclusionAndLockSanitization() {
        val acc = TotpAccount(id = "id-1", name = "alice", issuer = "GitHub", secretKey = "JBSWY3DPEHPK3PXP")
        val initial = AuthUiState().unlocked(listOf(acc))
        assertEquals(AuthRoute.Home, initial.route)
        assertEquals(AuthSheet.None, initial.activeSheet)
        assertFalse(initial.isLocked)

        // Opening a sheet keeps route on Home
        val withAddSheet = initial.openSheet(AuthSheet.AddMethod)
        assertEquals(AuthRoute.Home, withAddSheet.route)
        assertEquals(AuthSheet.AddMethod, withAddSheet.activeSheet)

        // Switching sheet replaces previous sheet mutually exclusively
        val withActionsSheet = withAddSheet.openSheet(AuthSheet.AccountActions(acc.id))
        assertEquals(AuthSheet.AccountActions(acc.id), withActionsSheet.activeSheet)

        // Navigating to another route automatically closes any open sheet
        val allRoutes = listOf(
            AuthRoute.SyncCenter,
            AuthRoute.VersionPicker,
            AuthRoute.NfcWizard,
            AuthRoute.SecurityCenter,
            AuthRoute.ConflictResolution,
            AuthRoute.QrScanner,
            AuthRoute.Home
        )
        var current = withActionsSheet
        for (route in allRoutes) {
            current = current.navigateTo(route)
            assertEquals(route, current.route)
            assertEquals(AuthSheet.None, current.activeSheet)
        }

        // Locking clears in-memory accounts, search, reveal state, route, sheets, and merge session
        val dirtyState = current
            .copy(
                searchQuery = "github",
                isSearchActive = true,
                tempRevealedAccountId = acc.id,
                pendingMergeSession = AuthSyncCoordinator.PendingMergeSession(
                    sourceLabel = "test",
                    crossConflicts = emptyList(),
                    autoResolvedCandidates = listOf(acc)
                )
            )
            .navigateTo(AuthRoute.SecurityCenter)
        val lockedState = dirtyState.locked()
        assertTrue(lockedState.isLocked)
        assertTrue(lockedState.accounts.isEmpty())
        assertEquals("", lockedState.searchQuery)
        assertFalse(lockedState.isSearchActive)
        assertNull(lockedState.tempRevealedAccountId)
        assertNull(lockedState.pendingMergeSession)
        assertEquals(AuthRoute.Home, lockedState.route)
        assertEquals(AuthSheet.None, lockedState.activeSheet)
    }

    @Test
    fun pullMergePlanner_resolveMergeSelections_handlesKeepLocalUseRemoteAndKeepBoth() {
        val localA = TotpAccount(id = "la", issuer = "SvcA", name = "user", secretKey = "AAAA2222AAAA2222")
        val remoteA = TotpAccount(id = "ra", issuer = "SvcA", name = "user", secretKey = "BBBB3333BBBB3333")
        val localB = TotpAccount(id = "lb", issuer = "SvcB", name = "user", secretKey = "CCCC4444CCCC4444")
        val remoteB = TotpAccount(id = "rb", issuer = "SvcB", name = "user", secretKey = "DDDD5555DDDD5555")
        val localC = TotpAccount(id = "lc", issuer = "SvcC", name = "user", secretKey = "EEEE6666EEEE6666")
        val remoteC = TotpAccount(id = "rc", issuer = "SvcC", name = "user", secretKey = "FFFF7777FFFF7777")
        val deletedD = TotpAccount(id = "dd", issuer = "SvcD", name = "old", secretKey = "GGGG2222GGGG2222")

        val plan = PullMergePlanner.planAgainstLocal(
            cloudCandidates = listOf(remoteA, remoteB, remoteC, deletedD),
            localAccounts = listOf(localA, localB, localC),
            localTombstones = setOf(deletedD.tombstoneIdHash())
        )
        assertEquals(3, plan.localConflicts.size)
        assertEquals(1, plan.previouslyDeleted.size)

        val choices = mapOf(
            PullMergePlanner.AccountIdentityKey.fromAccount(localA) to PullMergePlanner.LocalConflictChoice.KEEP_LOCAL,
            PullMergePlanner.AccountIdentityKey.fromAccount(localB) to PullMergePlanner.LocalConflictChoice.USE_REMOTE,
            PullMergePlanner.AccountIdentityKey.fromAccount(localC) to PullMergePlanner.LocalConflictChoice.KEEP_BOTH
        )
        val (toAdd, toUpdate, toRestore) = PullMergePlanner.resolveMergeSelections(
            localPlan = plan,
            choices = choices,
            restoreIds = setOf(deletedD.id)
        )

        assertEquals(1, toAdd.size)
        assertTrue(toAdd[0].name.contains("云端副本"))
        assertEquals("FFFF7777FFFF7777", toAdd[0].secretKey)
        assertEquals(1, toUpdate.size)
        assertEquals("DDDD5555DDDD5555", toUpdate[0].secretKey)
        assertEquals(1, toRestore.size)
        assertEquals(deletedD.id, toRestore[0].id)
    }

    @Test
    fun vaultSessionGuard_blocksStaleCoroutinesAcrossLockBoundary() {
        val guard = VaultSessionGuard()
        var locked = false
        val gen1 = guard.current()
        assertTrue(guard.isActive(gen1) { locked })

        locked = true
        guard.invalidateOnLock()
        assertFalse(guard.isActive(gen1) { locked })

        locked = false
        assertFalse("解锁后旧代际协程亦不得回写新会话", guard.isActive(gen1) { locked })
        val gen2 = guard.current()
        assertTrue(guard.isActive(gen2) { locked })
    }
}
