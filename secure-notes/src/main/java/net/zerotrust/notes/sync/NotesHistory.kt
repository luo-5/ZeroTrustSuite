package net.zerotrust.notes.sync

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import net.zerotrust.notes.LegacyDemoCleaner
import net.zerotrust.notes.NotesBackupKeyManager
import net.zerotrust.notes.NotesVaultEncoding
import net.zerotrust.notes.NotesVaultRepository
import net.zerotrust.notes.SecureNote
import net.zerotrust.notes.SyncManager
import net.zerotrust.sync.RelayApiClient.RemoteVersionMeta
import net.zerotrust.sync.RelayProfileStore
import net.zerotrust.sync.VersionedBlindRelaySync

data class NotesVersionPreview(
    val version: RemoteVersionMeta,
    val historical: Boolean,
    val cipherHash: String,
    val diff: NotesVersionDiffCalculator.Summary
) {
    fun requireMatch(versionId: String, hash: String) {
        require(version.versionId == versionId && cipherHash == hash) { "所选快照已变化，请重新对比" }
    }
}

/** Retain one candidate per ID even when the user selects many image-heavy snapshots. */
internal class NotesHistoryBatch {
    private val newest = linkedMapOf<String, Pair<Long, SecureNote>>()
    private var bytes = 0L
    val deleted = linkedSetOf<String>()
    var count = 0
        private set
    var lastHash = ""
        private set
    var exceeded = false
        private set

    fun add(version: VersionedBlindRelaySync.DecryptedVersion<SyncManager.UnpackedVaultData>) {
        val timestamp = version.clientTime.takeIf { it > 0 } ?: version.serverTime
        for (note in version.snapshot.notes) {
            val previous = newest[note.id]
            if (previous != null && previous.first >= timestamp) continue
            bytes += mediaBytes(note) - mediaBytes(previous?.second)
            if (bytes > NotesVaultEncoding.MAX_BYTES) {
                exceeded = true
                error(NotesVaultEncoding.LIMIT_MESSAGE)
            }
            newest[note.id] = timestamp to note
        }
        deleted.addAll(version.snapshot.deletedIds)
        count++
        lastHash = version.cipherHash
    }

    fun notes(): List<SecureNote> = newest.values.sortedByDescending { it.first }.map { it.second }

    private fun mediaBytes(note: SecureNote?): Long = note?.attachments.orEmpty().sumOf { it.dataBase64.length.toLong() }
}

internal class NotesHistory(
    private val repo: NotesVaultRepository,
    private val keys: NotesBackupKeyManager,
    private val profiles: RelayProfileStore,
    private val sync: VersionedBlindRelaySync<SyncManager.UnpackedVaultData>
) {
    suspend fun download(
        versions: List<RemoteVersionMeta>,
        historical: Boolean,
        previewOnly: Boolean,
        reviewed: NotesVersionPreview?,
        batch: NotesHistoryBatch,
        progress: (Int, Int, String) -> Unit
    ): VersionedBlindRelaySync.PullVersionsOutcome {
        if (reviewed != null) require(versions.single() == reviewed.version && historical == reviewed.historical)
        val key = keys.getFixedKeyChars()
        try {
            return profiles.activeConnection().use { relay ->
                sync.pullLatestOrHistoricalVersions(
                    serverBaseUrl = relay.baseUrl,
                    syncKeyChars = key,
                    selectedVersions = versions,
                    allowHistoricalRestore = historical,
                    updateWatermark = !previewOnly,
                    relayAdmissionKey = relay.admissionKey,
                    onProgress = progress
                ) { version ->
                    reviewed?.requireMatch(version.versionId, version.cipherHash)
                    batch.add(version)
                }
            }
        } finally {
            key.fill('\u0000')
        }
    }

    suspend fun compare(
        version: RemoteVersionMeta,
        historical: Boolean,
        unlocked: Set<String>
    ): NotesVersionPreview? = withContext(Dispatchers.Default) {
        val batch = NotesHistoryBatch()
        val outcome = download(listOf(version), historical, true, null, batch) { _, _, _ -> }
        if (outcome.blockedVersions.isNotEmpty() || batch.count != 1 || repo.isLocked()) return@withContext null
        val remote = batch.notes().filterNot { LegacyDemoCleaner.isBuiltInDemoNote(it) }
        val diff = NotesVersionDiffCalculator.calculate(repo.loadNotes(), remote, unlocked)
        NotesVersionPreview(version, historical, batch.lastHash, diff)
    }
}
