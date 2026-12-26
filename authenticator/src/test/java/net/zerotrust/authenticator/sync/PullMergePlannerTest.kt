package net.zerotrust.authenticator.sync

import net.zerotrust.authenticator.OtpType
import net.zerotrust.authenticator.TotpAccount
import org.junit.Assert.*
import org.junit.Test

class PullMergePlannerTest {

    @Test
    fun testNormalizeSecretAndAlgorithm() {
        assertEquals("JBSWY3DPEHPK3PXP", PullMergePlanner.normalizeSecret(" jb sw-y3dp=ehpk3pxp= "))
        assertEquals("HMACSHA1", PullMergePlanner.normalizeAlgorithm("sha1"))
        assertEquals("HMACSHA256", PullMergePlanner.normalizeAlgorithm("hmacsha256"))
        assertEquals("HMACSHA512", PullMergePlanner.normalizeAlgorithm("SHA512"))
    }

    @Test
    fun testSingleVersionEmptyLocal_AllAdded() {
        val acc1 = TotpAccount(issuer = "GitHub", name = "user1", secretKey = "JBSWY3DPEHPK3PXP")
        val acc2 = TotpAccount(issuer = "Google", name = "user2", secretKey = "KRSXG5CTMVRXEZLU")

        val snap = PullMergePlanner.VersionAccountsSnapshot(
            versionId = "v_20261031_000001",
            versionTimestamp = 1761800000000L,
            accounts = listOf(acc1, acc2)
        )

        val crossRes = PullMergePlanner.planCrossVersion(listOf(snap))
        assertTrue(crossRes.conflicts.isEmpty())
        assertEquals(2, crossRes.autoResolved.size)

        val localPlan = PullMergePlanner.planAgainstLocal(
            cloudCandidates = crossRes.autoResolved,
            localAccounts = emptyList(),
            localTombstones = emptySet()
        )

        assertEquals(2, localPlan.toAdd.size)
        assertTrue(localPlan.skippedIdentical.isEmpty())
        assertTrue(localPlan.localConflicts.isEmpty())
        assertTrue(localPlan.previouslyDeleted.isEmpty())
    }

    @Test
    fun testMultiVersionIdenticalValues_MergedWithoutConflict() {
        val accV1 = TotpAccount(issuer = "GitHub", name = "me", secretKey = "JBSWY3DPEHPK3PXP")
        val accV2 = TotpAccount(issuer = "github", name = "ME", secretKey = "jb sw-y3dp-ehpk3pxp") // 格式大小写不同但实质一致

        val snap1 = PullMergePlanner.VersionAccountsSnapshot("v1", 1000L, listOf(accV1))
        val snap2 = PullMergePlanner.VersionAccountsSnapshot("v2", 2000L, listOf(accV2))

        val crossRes = PullMergePlanner.planCrossVersion(listOf(snap1, snap2))
        assertTrue("同值应自动合并", crossRes.conflicts.isEmpty())
        assertEquals(1, crossRes.autoResolved.size)
    }

    @Test
    fun testMultiVersionDifferentValues_TriggersCrossVersionConflict() {
        val accV1 = TotpAccount(issuer = "GitHub", name = "me", secretKey = "JBSWY3DPEHPK3PXP")
        val accV2 = TotpAccount(issuer = "GitHub", name = "me", secretKey = "KRSXG5CTMVRXEZLU") // 密钥完全不同

        val snap1 = PullMergePlanner.VersionAccountsSnapshot("v1", 1000L, listOf(accV1))
        val snap2 = PullMergePlanner.VersionAccountsSnapshot("v2", 2000L, listOf(accV2))

        val crossRes = PullMergePlanner.planCrossVersion(listOf(snap1, snap2))
        assertEquals(1, crossRes.conflicts.size)
        val conflict = crossRes.conflicts[0]
        assertEquals("github", conflict.identity.issuer)
        assertEquals("me", conflict.identity.name)
        assertEquals(2, conflict.variants.size)
    }

    @Test
    fun testHotpCounterDifference_AutoPicksMaxCounterWithoutConflict() {
        val acc1 = TotpAccount(
            issuer = "LinuxDo",
            name = "admin",
            secretKey = "JBSWY3DPEHPK3PXP",
            otpType = OtpType.HOTP,
            counter = 5L,
            updatedAt = 1000L
        )
        val acc2 = TotpAccount(
            issuer = "LinuxDo",
            name = "admin",
            secretKey = "JBSWY3DPEHPK3PXP",
            otpType = OtpType.HOTP,
            counter = 12L,
            updatedAt = 2000L
        )

        val snap1 = PullMergePlanner.VersionAccountsSnapshot("v1", 1000L, listOf(acc1))
        val snap2 = PullMergePlanner.VersionAccountsSnapshot("v2", 2000L, listOf(acc2))

        val crossRes = PullMergePlanner.planCrossVersion(listOf(snap1, snap2))
        assertTrue("HOTP仅计数器差异不应弹冲突", crossRes.conflicts.isEmpty())
        assertEquals(1, crossRes.autoResolved.size)
        assertEquals(12L, crossRes.autoResolved[0].counter)
    }

    @Test
    fun testLocalComparison_IdenticalSkipped_DifferentConflict_DeletedFiltered() {
        val cloud1 = TotpAccount(issuer = "GitHub", name = "work", secretKey = "KEY1111111111111")
        val cloud2 = TotpAccount(issuer = "Google", name = "personal", secretKey = "KEY2222222222222")
        val cloud3 = TotpAccount(issuer = "AWS", name = "root", secretKey = "KEY3333333333333")

        val localExistingSame = TotpAccount(issuer = "GitHub", name = "work", secretKey = "KEY1111111111111")
        val localExistingDiff = TotpAccount(issuer = "Google", name = "personal", secretKey = "DIFFERENTKEY999")

        // 假设 AWS 账号此前在本机已被删除并记录了墓碑
        val tombstones = setOf(cloud3.tombstoneFingerprintHash(), cloud3.tombstoneIdHash())

        val plan = PullMergePlanner.planAgainstLocal(
            cloudCandidates = listOf(cloud1, cloud2, cloud3),
            localAccounts = listOf(localExistingSame, localExistingDiff),
            localTombstones = tombstones
        )

        // cloud1 与 localExistingSame 相同 -> skippedIdentical
        assertEquals(1, plan.skippedIdentical.size)
        assertEquals("GitHub", plan.skippedIdentical[0].issuer)

        // cloud2 与 localExistingDiff 冲突 -> localConflicts
        assertEquals(1, plan.localConflicts.size)
        assertEquals("Google", plan.localConflicts[0].displayName)

        // cloud3 命中墓碑 -> previouslyDeleted
        assertEquals(1, plan.previouslyDeleted.size)
        assertEquals("AWS", plan.previouslyDeleted[0].issuer)

        // 没有真正的新增（除冲突与墓碑外）
        assertTrue(plan.toAdd.isEmpty())
    }

    @Test
    fun localHotpAheadRequiresUploadAndLegacyMarkersRemainRecognized() {
        val peer = TotpAccount(issuer = "demo", name = "test", secretKey = "MZXW6", otpType = OtpType.HOTP)
        val advanced = peer.copy(counter = 3)
        assertTrue(PullMergePlanner.needsUpload(listOf(advanced), listOf(peer)))
        assertFalse(PullMergePlanner.needsUpload(listOf(peer), listOf(advanced)))
        for (marker in listOf(peer.id, peer.normalizedFingerprint(), peer.legacyNormalizedFingerprint())) {
            for (token in listOf(marker, TotpAccount.normalizeTombstoneToken(marker))) {
                val plan = PullMergePlanner.planAgainstLocal(listOf(advanced), emptyList(), setOf(token))
                assertEquals(listOf(advanced), plan.previouslyDeleted)
                assertTrue(plan.toAdd.isEmpty())
            }
        }
    }
}
