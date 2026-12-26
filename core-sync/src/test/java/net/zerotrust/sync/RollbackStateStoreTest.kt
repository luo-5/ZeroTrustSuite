package net.zerotrust.sync

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RollbackStateStoreTest {

    private val vaultA = "a".repeat(64)
    private val vaultB = "b".repeat(64)
    private val hash1 = "1".repeat(64)
    private val hash2 = "2".repeat(64)
    private val hash2Evil = "e".repeat(64)
    private val hash3 = "3".repeat(64)
    private val hash4 = "4".repeat(64)

    @Test
    fun monotonicIncrease_andNextOutgoingMetadata_trackChainAccurately() {
        val store = RollbackStateStore(RollbackStateStore.InMemoryStorage())

        // Initial outgoing metadata starts at (1, "genesis")
        assertEquals(1L to ZeroTrustEnvelopeV3.GENESIS_PREV_HASH, store.nextOutgoingMetadata(SyncNamespace.AUTHENTICATOR, vaultA))

        // First incoming accepted
        assertEquals(
            RollbackStateStore.ValidationResult.Accepted,
            store.validateIncoming(
                namespace = SyncNamespace.AUTHENTICATOR,
                vaultId = vaultA,
                incomingSeq = 1L,
                incomingPrevHash = ZeroTrustEnvelopeV3.GENESIS_PREV_HASH,
                incomingCipherHash = hash1
            )
        )
        store.recordAccepted(SyncNamespace.AUTHENTICATOR, vaultA, seq = 1L, cipherHash = hash1, nowMs = 1000L)

        // Next outgoing advances to (2, hash1)
        assertEquals(2L to hash1, store.nextOutgoingMetadata(SyncNamespace.AUTHENTICATOR, vaultA))

        // Higher incoming seq=2 with matching prevHash=hash1 accepted
        assertEquals(
            RollbackStateStore.ValidationResult.Accepted,
            store.validateIncoming(
                namespace = SyncNamespace.AUTHENTICATOR,
                vaultId = vaultA,
                incomingSeq = 2L,
                incomingPrevHash = hash1,
                incomingCipherHash = hash2
            )
        )
        store.recordAccepted(SyncNamespace.AUTHENTICATOR, vaultA, seq = 2L, cipherHash = hash2, nowMs = 2000L)
        assertEquals(3L to hash2, store.nextOutgoingMetadata(SyncNamespace.AUTHENTICATOR, vaultA))
    }

    @Test
    fun rollbackAttempt_blockedWhenRemoteSeqIsLowerThanLocalHighWater() {
        val store = RollbackStateStore(RollbackStateStore.InMemoryStorage())
        store.recordAccepted(SyncNamespace.SECURE_NOTES, vaultA, seq = 5L, cipherHash = hash2)

        val res = store.validateIncoming(
            namespace = SyncNamespace.SECURE_NOTES,
            vaultId = vaultA,
            incomingSeq = 4L,
            incomingPrevHash = hash1,
            incomingCipherHash = hash1,
            allowHistoricalRestore = false
        )
        assertTrue(res is RollbackStateStore.ValidationResult.RollbackBlocked)
        val blocked = res as RollbackStateStore.ValidationResult.RollbackBlocked
        assertEquals(5L, blocked.localHighWaterSeq)
        assertEquals(4L, blocked.remoteSeq)

        // Downgrade to legacy V1/V2 (seq=0) is also blocked
        val downgrade = store.validateIncoming(
            namespace = SyncNamespace.SECURE_NOTES,
            vaultId = vaultA,
            incomingSeq = 0L,
            incomingPrevHash = ZeroTrustEnvelopeV3.GENESIS_PREV_HASH,
            incomingCipherHash = hash1,
            allowHistoricalRestore = false
        )
        assertTrue(downgrade is RollbackStateStore.ValidationResult.RollbackBlocked)
    }

    @Test
    fun substitutionAtEqualSeq_andPrevHashFork_areBlocked() {
        val store = RollbackStateStore(RollbackStateStore.InMemoryStorage())
        store.recordAccepted(SyncNamespace.AUTHENTICATOR, vaultA, seq = 2L, cipherHash = hash2)

        // Same seq + same hash (case-insensitive) -> AlreadyAtLatest
        val idempotent = store.validateIncoming(
            namespace = SyncNamespace.AUTHENTICATOR,
            vaultId = vaultA,
            incomingSeq = 2L,
            incomingPrevHash = hash1,
            incomingCipherHash = hash2.uppercase(),
            allowHistoricalRestore = false
        )
        assertEquals(RollbackStateStore.ValidationResult.AlreadyAtLatest, idempotent)

        // Same seq + different hash -> ForkOrSubstitutionBlocked
        val substitution = store.validateIncoming(
            namespace = SyncNamespace.AUTHENTICATOR,
            vaultId = vaultA,
            incomingSeq = 2L,
            incomingPrevHash = hash1,
            incomingCipherHash = hash2Evil,
            allowHistoricalRestore = false
        )
        assertTrue(substitution is RollbackStateStore.ValidationResult.ForkOrSubstitutionBlocked)

        // Linear progression seq = localHighWaterSeq + 1 (3) with WRONG prevHash -> ForkOrSubstitutionBlocked!
        val linearFork = store.validateIncoming(
            namespace = SyncNamespace.AUTHENTICATOR,
            vaultId = vaultA,
            incomingSeq = 3L,
            incomingPrevHash = hash1, // should be hash2!
            incomingCipherHash = hash3,
            allowHistoricalRestore = false
        )
        assertTrue(linearFork is RollbackStateStore.ValidationResult.ForkOrSubstitutionBlocked)

        // Linear progression seq=3 with "genesis" prevHash -> ForkOrSubstitutionBlocked!
        val genesisResetLinear = store.validateIncoming(
            namespace = SyncNamespace.AUTHENTICATOR,
            vaultId = vaultA,
            incomingSeq = 3L,
            incomingPrevHash = ZeroTrustEnvelopeV3.GENESIS_PREV_HASH,
            incomingCipherHash = hash3,
            allowHistoricalRestore = false
        )
        assertTrue(genesisResetLinear is RollbackStateStore.ValidationResult.ForkOrSubstitutionBlocked)

        // Non-linear jump seq=5 with "genesis" prevHash while localHighWaterSeq=2 -> ForkOrSubstitutionBlocked!
        val genesisResetJump = store.validateIncoming(
            namespace = SyncNamespace.AUTHENTICATOR,
            vaultId = vaultA,
            incomingSeq = 5L,
            incomingPrevHash = ZeroTrustEnvelopeV3.GENESIS_PREV_HASH,
            incomingCipherHash = hash4,
            allowHistoricalRestore = false
        )
        assertTrue(genesisResetJump is RollbackStateStore.ValidationResult.ForkOrSubstitutionBlocked)

        // Linear progression seq=3 with matching prevHash=hash2 (case-insensitive) -> Accepted!
        val validLinear = store.validateIncoming(
            namespace = SyncNamespace.AUTHENTICATOR,
            vaultId = vaultA,
            incomingSeq = 3L,
            incomingPrevHash = hash2.uppercase(),
            incomingCipherHash = hash3,
            allowHistoricalRestore = false
        )
        assertEquals(RollbackStateStore.ValidationResult.Accepted, validLinear)
    }

    @Test
    fun explicitHistoricalRestore_permitsReadWithoutLoweringWatermarkOrWipingTofu() {
        val store = RollbackStateStore(RollbackStateStore.InMemoryStorage())
        store.recordAccepted(SyncNamespace.AUTHENTICATOR, vaultA, seq = 10L, cipherHash = hash3)

        // Explicitly authorized historical restore to seq=3 is permitted
        val allowed = store.validateIncoming(
            namespace = SyncNamespace.AUTHENTICATOR,
            vaultId = vaultA,
            incomingSeq = 3L,
            incomingPrevHash = hash1,
            incomingCipherHash = hash2,
            allowHistoricalRestore = true
        )
        assertEquals(RollbackStateStore.ValidationResult.Accepted, allowed)

        // Recording historical restore to seq=3 MUST NOT lower highWaterSeq or replace hash3!
        store.recordHistoricalRestore(SyncNamespace.AUTHENTICATOR, vaultA, restoredSeq = 3L, cipherHash = hash2)
        val stateAfterV3Restore = store.getState(SyncNamespace.AUTHENTICATOR, vaultA)
        assertEquals(10L, stateAfterV3Restore.highWaterSeq)
        assertEquals(hash3, stateAfterV3Restore.lastCipherHash)
        assertEquals(11L to hash3, store.nextOutgoingMetadata(SyncNamespace.AUTHENTICATOR, vaultA))

        // Restoring legacy V1/V2 (seq=0, cipherHash="") MUST NOT reset watermark to TOFU (0, "")!
        store.recordHistoricalRestore(SyncNamespace.AUTHENTICATOR, vaultA, restoredSeq = 0L, cipherHash = "")
        val stateAfterLegacyRestore = store.getState(SyncNamespace.AUTHENTICATOR, vaultA)
        assertEquals(10L, stateAfterLegacyRestore.highWaterSeq)
        assertEquals(hash3, stateAfterLegacyRestore.lastCipherHash)

        // Subsequent normal pull serving stale seq=5 MUST STILL be blocked!
        val staleAfterRestore = store.validateIncoming(
            namespace = SyncNamespace.AUTHENTICATOR,
            vaultId = vaultA,
            incomingSeq = 5L,
            incomingPrevHash = hash1,
            incomingCipherHash = hash2,
            allowHistoricalRestore = false
        )
        assertTrue(staleAfterRestore is RollbackStateStore.ValidationResult.RollbackBlocked)
    }

    @Test
    fun namespaceAndVaultIdIsolation_areStrictlyScoped() {
        val store = RollbackStateStore(RollbackStateStore.InMemoryStorage())
        store.recordAccepted(SyncNamespace.AUTHENTICATOR, vaultA, seq = 8L, cipherHash = hash1)

        assertEquals(1L to ZeroTrustEnvelopeV3.GENESIS_PREV_HASH, store.nextOutgoingMetadata(SyncNamespace.SECURE_NOTES, vaultA))
        assertEquals(1L to ZeroTrustEnvelopeV3.GENESIS_PREV_HASH, store.nextOutgoingMetadata(SyncNamespace.AUTHENTICATOR, vaultB))

        store.recordAccepted(SyncNamespace.AUTHENTICATOR, vaultA, seq = 3L, cipherHash = hash2)
        assertEquals(8L, store.getState(SyncNamespace.AUTHENTICATOR, vaultA).highWaterSeq)
        assertEquals(hash1, store.getState(SyncNamespace.AUTHENTICATOR, vaultA).lastCipherHash)
    }

    @Test
    fun relaySwitchSeparatesWatermarksAndAdoptsOriginalKeys() {
        val namespace = SyncNamespace.AUTHENTICATOR
        val first = "https://relay.example.com/api/sync"
        val storage = RollbackStateStore.InMemoryStorage()
        RollbackStateStore(storage).recordAccepted(namespace, vaultA, 8, hash1)
        val store = RollbackStateStore(storage, RollbackStateStore.relayId(namespace, first))
        val alias = store.forRelay(namespace, "https://RELAY.example.com:443/api/sync/auth/")
        assertEquals(8L, alias.getState(namespace, vaultA).highWaterSeq)
        val second = store.forRelay(namespace, "$first/backup")
        assertEquals(0L, second.getState(namespace, vaultA).highWaterSeq)
        second.recordAccepted(namespace, vaultA, 2, hash2)
        assertEquals(8L, store.forRelay(namespace, first).getState(namespace, vaultA).highWaterSeq)
        assertEquals(2L, store.forRelay(namespace, "$first/backup/").getState(namespace, vaultA).highWaterSeq)
    }

    @Test
    fun concurrentEqualSequenceCommitKeepsFirstAcceptedHash() {
        val store = RollbackStateStore(RollbackStateStore.InMemoryStorage())
        val namespace = SyncNamespace.SECURE_NOTES
        store.recordAccepted(namespace, vaultA, 4, hash1)
        store.recordAccepted(namespace, vaultA, 4, hash2)
        assertEquals(hash1, store.getState(namespace, vaultA).lastCipherHash)
    }

    @Test
    fun uncommittedRelayBindingCannotSilentlyStartANewChain() {
        val store = RollbackStateStore(RollbackStateStore.InMemoryStorage(), "")
        val result = runCatching { store.forRelay(SyncNamespace.AUTHENTICATOR, "https://example.invalid") }
        org.junit.Assert.assertTrue(result.isFailure)
    }
}
