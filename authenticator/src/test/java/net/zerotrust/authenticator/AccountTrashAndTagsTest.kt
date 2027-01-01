package net.zerotrust.authenticator

import java.io.File
import kotlinx.coroutines.runBlocking
import net.zerotrust.authenticator.sync.PullMergePlanner
import net.zerotrust.authenticator.ui.components.formatOtpCode
import org.json.JSONArray
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class AccountTrashAndTagsTest {
    @get:Rule val folder = TemporaryFolder()
    private val backend = FakeAesGcmVaultBackend()
    private val prefs = AuthSecurityPreferences(InMemoryKeyValueBackend(), InMemoryKeyValueBackend())
    private val now = System.currentTimeMillis()
    private val account = TotpAccount(name = "user", issuer = "test", secretKey = "JBSWY3DPEHPK3PXP", updatedAt = now - 1000)
    private val trashed = AccountPolicy.move(account, true, now)

    @Test
    fun legacyJsonOmitsNewDefaultsAndNewFieldsRoundTrip() {
        val old = account.toJson()
        for (key in listOf("isTrashed", "trashedAt", "tags")) assertFalse(old.has(key))
        assertEquals(account, TotpAccount.fromJson(old))
        val changed = trashed.copy(tags = listOf("work", "银行"))
        assertEquals(changed, TotpAccount.fromJson(changed.toJson()))
        assertEquals(now, TotpAccount.fromJson(changed.toJson().put("trashedAt", 0)).trashedAt)
        val data = EncryptedBackupManager.serializeInnerSnapshot(listOf(changed), emptySet())
        try {
            assertEquals(changed, EncryptedBackupManager.parseInnerSnapshot(data).accounts.single())
        } finally {
            data.fill(0)
        }
    }

    @Test
    fun filtersSearchTagsAndIgnoreTrash() {
        val tagged = account.copy(tags = AccountPolicy.parseTags(" work, Work，bank,,工作 "))
        val hidden = trashed.copy(tags = listOf("only-hidden"))
        val list = listOf(tagged, hidden)
        assertEquals(listOf("bank", "work", "工作"), AccountPolicy.tags(list))
        assertEquals(listOf(tagged), AccountPolicy.filter(list, "wor", "BANK"))
        assertTrue(AccountPolicy.filter(list, "hidden", null).isEmpty())
        assertEquals(listOf(tagged), AccountPolicy.filter(list, "USER", null))
        assertTrue(AccountPolicy.filter(list, "", "other").isEmpty())
    }

    @Test
    fun previewAppearsOnlyInFinalFiveSecondsAndTracksNextStep() {
        try {
            for (period in listOf(15, 30, 60)) {
                val row = account.copy(period = period, digits = 8)
                val boundary = 100L * period
                assertNull(TotpGenerator.nextPeriodPreview(row, boundary - 6))
                val expected = TotpGenerator.generateForAccount(row, boundary)
                for (seconds in 1L..5L) {
                    val next = requireNotNull(TotpGenerator.nextPeriodPreview(row, boundary - seconds))
                    assertEquals(expected, next)
                    assertEquals("•••• ••••", formatOtpCode(next, true))
                }
                assertNull(TotpGenerator.nextPeriodPreview(row, boundary))
                assertNull(TotpGenerator.nextPeriodPreview(row.copy(otpType = OtpType.HOTP), boundary - 1))
                assertNull(TotpGenerator.nextPeriodPreview(row.copy(isTrashed = true), boundary - 1))
            }
        } finally {
            TotpGenerator.clearCache()
        }
    }

    @Test
    fun softDeletePersistsEncryptedWithoutTombstoneAndRestoreResetsTime() = runBlocking {
        val dir = folder.newFolder()
        val store = AccountStorage(dir, backend, prefs)
        store.saveAccounts(listOf(account))
        assertEquals(trashed, store.deleteAccount(account.id, now).single())
        assertTrue(prefs.getDeletedTombstones().isEmpty())
        assertFalse(File(dir, AccountStorage.VAULT_FILE_NAME).readBytes().decodeToString().contains(account.secretKey))
        val restarted = AccountStorage(dir, backend, prefs)
        assertEquals(trashed, restarted.loadAccounts().single())
        val restored = restarted.restoreAccount(account.id, now + 1).single()
        assertFalse(restored.isTrashed)
        assertEquals(0L, restored.trashedAt)
        assertTrue(prefs.getDeletedTombstones().isEmpty())
        assertEquals(listOf(restored), restarted.permanentlyDeleteAccounts(setOf(restored.id)))
    }

    @Test
    fun purgeOnColdLoadAndOnSaveEmitsOnlyHashedMarkers() = runBlocking {
        assertFalse(AccountPolicy.expired(trashed, now + AccountPolicy.RETENTION_MS - 1))
        assertTrue(AccountPolicy.expired(trashed, now + AccountPolicy.RETENTION_MS))
        val expired = trashed.copy(trashedAt = now - AccountPolicy.RETENTION_MS)
        for (cold in listOf(true, false)) {
            val dir = folder.newFolder()
            prefs.setDeletedTombstones(emptySet())
            val store = AccountStorage(dir, backend, prefs)
            if (cold) {
                val plain = JSONArray().put(expired.toJson()).toString().toByteArray()
                try {
                    backend.writeV2(File(dir, AccountStorage.VAULT_FILE_NAME), plain, AccountStorage.VAULT_PURPOSE_AAD)
                } finally { plain.fill(0) }
            } else store.saveAccounts(listOf(expired))
            assertTrue(store.loadAccounts().isEmpty())
            val markers = prefs.getDeletedTombstones()
            assertTrue(markers.all(TotpAccount::isHashedTombstone))
            assertTrue(expired.tombstoneIdHash() in markers)
            assertTrue(expired.tombstoneFingerprintHash() in markers)
            assertTrue(AccountStorage(dir, backend, prefs).loadAccounts().isEmpty())
        }
    }

    @Test
    fun permanentRemovalTargetsOnlyConfirmedTrashedItems() = runBlocking {
        val store = AccountStorage(folder.newFolder(), backend, prefs)
        val second = trashed.copy(id = "b", name = "second")
        val active = account.copy(id = "c", name = "active")
        store.saveAccounts(listOf(trashed, second, active))
        val remaining = store.permanentlyDeleteAccounts(setOf(trashed.id, active.id))
        assertEquals(setOf(second.id, active.id), remaining.map { it.id }.toSet())
        assertTrue(trashed.tombstoneIdHash() in prefs.getDeletedTombstones())
        assertFalse(active.tombstoneIdHash() in prefs.getDeletedTombstones())
        assertEquals(listOf(active), store.permanentlyDeleteAccounts(remaining.map { it.id }.toSet()))
    }

    @Test
    fun deletionWinsAnEqualTimeTieAndNewerRestoreKeepsCounter() {
        val live = account.copy(updatedAt = now, otpType = OtpType.HOTP, counter = 12, tags = listOf("bank"))
        val deleted = trashed.copy(otpType = OtpType.HOTP, counter = 5)
        val planner = PullMergePlanner
        val merged = planner.planAgainstLocal(listOf(deleted), listOf(live), emptySet()).toAdd.single()
        assertTrue(merged.isTrashed)
        assertEquals(12L, merged.counter)
        assertEquals(live.tags, merged.tags)
        assertTrue(planner.needsUpload(listOf(merged), listOf(live)))
        val restored = AccountPolicy.move(deleted, false, now + 1)
        val later = planner.planAgainstLocal(listOf(restored), listOf(merged), emptySet()).toAdd.single()
        assertFalse(later.isTrashed)
        assertEquals(12L, later.counter)
        val snapshots = listOf(
            PullMergePlanner.VersionAccountsSnapshot("restored", 1, listOf(restored)),
            PullMergePlanner.VersionAccountsSnapshot("later-upload-of-old-edit", 2, listOf(merged))
        )
        assertEquals(later, planner.planCrossVersion(snapshots).autoResolved.single())
    }

    @Test
    fun remoteTrashIsRestorableAndDoesNotCreateTombstones() = runBlocking {
        val store = AccountStorage(folder.newFolder(), backend, prefs)
        store.saveAccounts(listOf(account))
        val plan = PullMergePlanner.planAgainstLocal(listOf(trashed), listOf(account), emptySet())
        store.applyResolvedMerge(plan.toAdd, emptyList(), emptyList(), listOf(account))
        assertEquals(trashed, store.loadAccounts().single())
        assertTrue(prefs.getDeletedTombstones().isEmpty())
        store.restorePreOpSnapshot().getOrThrow()
        assertEquals(account, store.loadAccounts().single())
    }

    @Test
    fun sameIdSurvivesRenameAndOlderTrashSnapshotsInEitherOrder() {
        val renamed = AccountPolicy.move(trashed, false, now + 2).copy(name = "renamed")
        val planner = PullMergePlanner
        val snapshots = listOf(
            PullMergePlanner.VersionAccountsSnapshot("a", 20, listOf(renamed)),
            PullMergePlanner.VersionAccountsSnapshot("b", 30, listOf(trashed))
        )
        for (versions in listOf(snapshots, snapshots.reversed())) {
            assertEquals(listOf(renamed), planner.planCrossVersion(versions).autoResolved)
        }
        assertEquals(listOf(renamed), planner.planAgainstLocal(listOf(renamed), listOf(trashed), emptySet()).toAdd)
        assertEquals(listOf(renamed), planner.planAgainstLocal(listOf(trashed), listOf(renamed), emptySet()).skippedIdentical)
    }

    @Test
    fun plaintextTransferAlwaysOmitsTrashedEntries() {
        val live = account.copy(name = "active")
        val bytes = net.zerotrust.authenticator.ui.AuthTransferBuffer.exportUris(listOf(live, trashed))
        try {
            assertEquals(live.toOtpAuthUri() + "\n", bytes.decodeToString())
        } finally {
            bytes.fill(0)
        }
    }

    @Test
    fun pendingChangeTracksDurableEditsAndUndoWithoutSyncLoops() = runBlocking {
        val store = AccountStorage(folder.newFolder(), backend, prefs)
        var changes = 0
        store.observeMutations { changes++ }
        store.loadAccounts()
        assertEquals(0, changes)
        store.saveAccounts(listOf(account))
        assertEquals(1, changes)
        store.applyResolvedMerge(listOf(trashed), emptyList(), emptyList(), listOf(account), twoWaySync = true)
        assertEquals(listOf(trashed), store.loadAccounts())
        assertEquals(1, changes)
        store.restorePreOpSnapshot().getOrThrow()
        assertEquals(listOf(account), store.loadAccounts())
        assertEquals(2, changes)
        store.lockVault()
        store.saveAccounts(emptyList())
        assertEquals(2, changes)
    }

    @Test
    fun newerPinCaseAndMoveReachOtherVaultWithoutUploadingStaleMetadata() = runBlocking {
        val store = AccountStorage(folder.newFolder(), backend, prefs)
        val changed = account.copy(isPinned = true, name = "User", updatedAt = now)
        val planner = PullMergePlanner
        assertTrue(planner.needsUpload(listOf(changed), listOf(account)))
        assertTrue(planner.needsUpload(listOf(changed.copy(name = account.name)), listOf(account)))
        assertTrue(planner.needsUpload(listOf(changed.copy(isPinned = false)), listOf(account)))
        store.saveAccounts(listOf(changed))
        val newer = changed.copy(isPinned = false, updatedAt = now + 1)
        val edits = planner.planAgainstLocal(listOf(newer), listOf(changed), emptySet()).toAdd
        store.applyResolvedMerge(edits, emptyList(), emptyList(), listOf(changed), twoWaySync = true)
        assertEquals(listOf(newer), store.loadAccounts())
        assertFalse(planner.needsUpload(store.loadAccounts(), listOf(newer)))
        val other = account.copy(id = "second", name = "next", updatedAt = now - 1)
        val original = listOf(account, other)
        store.saveAccounts(original)
        val moved = store.moveAccount(other.id, true)
        assertEquals("second", moved.first().id)
        assertTrue(planner.needsUpload(moved, original))
        assertFalse(planner.needsUpload(original, moved))
        store.saveAccounts(original)
        store.applyResolvedMerge(emptyList(), emptyList(), emptyList(), original, twoWaySync = true, remoteOrder = moved)
        assertEquals(moved, store.loadAccounts())
        assertFalse(planner.needsUpload(store.loadAccounts(), moved))
    }

    @Test
    fun homeCountLabelShowsTotalOrFilteredCounts() {
        assertEquals("共 0 个令牌", AccountPolicy.homeCountLabel(0, 0, false))
        assertEquals("共 23 个令牌", AccountPolicy.homeCountLabel(23, 23, false))
        assertEquals("显示 3 / 共 23 个令牌", AccountPolicy.homeCountLabel(23, 3, true))
    }
}
