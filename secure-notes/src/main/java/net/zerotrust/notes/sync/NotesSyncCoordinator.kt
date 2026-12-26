package net.zerotrust.notes.sync

import android.content.Context
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.coroutines.sync.withLock
import net.zerotrust.notes.LegacyDemoCleaner
import net.zerotrust.notes.NoteExpiry
import net.zerotrust.notes.ElapsedTimer
import net.zerotrust.notes.NotesBackupKeyManager
import net.zerotrust.notes.NotesCloudSyncManager
import net.zerotrust.notes.NotesVaultRepository
import net.zerotrust.notes.SecureNote
import net.zerotrust.notes.SyncManager
import net.zerotrust.notes.NotesPreferences
import net.zerotrust.sync.RelayConnection
import net.zerotrust.sync.RelayProfileStore
import net.zerotrust.sync.RelayApiClient
import net.zerotrust.sync.RollbackStateStore
import net.zerotrust.sync.SyncNamespace
import net.zerotrust.sync.VersionedBlindRelaySync
import java.util.Arrays

/**
 * 安全记事本统一同步与导入导出协调器：
 * 1. 基于 `:core-sync` `VersionedBlindRelaySync` + `RollbackStateStore` + `PreOpSnapshotStore` 实现防回滚与可撤销同步。
 * 2. 网络请求在 `repo.mutationMutex` 外执行，提交合并前持锁重读最新本地状态与墓碑并落盘前置快照，
 *    彻底杜绝并发编辑在网络往返期间被同步静默覆盖。
 * 3. 支持 `.ztbak` / `.ztnote` 本机同步密钥优先解密 + 独立口令二次引导闭环。
 */
class NotesSyncCoordinator(
    private val appContext: Context,
    private val repo: NotesVaultRepository,
    private val keyManager: NotesBackupKeyManager,
    private val rollbackStore: RollbackStateStore = NotesCloudSyncManager.createRollbackStore(appContext),
    private val versionedSync: VersionedBlindRelaySync<SyncManager.UnpackedVaultData> =
        NotesCloudSyncManager.createVersionedSync(rollbackStore),
    private val deviceIdProvider: () -> String = { "${Build.MANUFACTURER}-${Build.MODEL}".take(48) }
) {
    val relayProfiles = RelayProfileStore.create(
        appContext, SyncNamespace.SECURE_NOTES, NotesPreferences.PREFS_NAME,
        checkNotNull(repo.v2KeyStoreManager), NotesCloudSyncManager.legacyServerUrl(appContext),
        repo.preferences::hasRelayAdmissionKey, repo.preferences::getRelayAdmissionKeyChars
    )

    fun getServerUrl(): String = relayProfiles.displayProfile()?.baseUrl.orEmpty()
    fun hasRelayAdmissionKey(): Boolean = relayProfiles.displayProfile()?.hasAdmissionKey == true
    fun getSyncKeyStore() = keyManager.syncKeyStore

    fun getHighWaterSeq(): Long {
        if (repo.isLocked()) return 0L
        val keyChars = try {
            keyManager.getFixedKeyChars()
        } catch (_: net.zerotrust.crypto.SyncKeyUnavailableException) {
            return 0L
        }
        return try {
            NotesCloudSyncManager.readHighWaterSeq(rollbackStore.forRelay(SyncNamespace.SECURE_NOTES, getServerUrl()), keyChars)
        } catch (_: Exception) {
            // The settings screen must still open if the previous endpoint is no longer usable.
            0L
        } finally {
            Arrays.fill(keyChars, '\u0000')
        }
    }

    suspend fun fetchVersionList(limit: Int = 20): VersionedBlindRelaySync.VersionListResult {
        repo.snapshotForTransfer()
        val keyChars = keyManager.getFixedKeyChars()
        var connection: RelayConnection? = null
        return try {
            val relay = relayProfiles.activeConnection().also { connection = it }
            versionedSync.listRecentVersions(
                serverBaseUrl = relay.baseUrl,
                syncKeyChars = keyChars,
                limit = limit,
                relayAdmissionKey = relay.admissionKey
            )
        } finally {
            Arrays.fill(keyChars, '\u0000')
            connection?.close()
        }
    }

    suspend fun syncNow(): NotesSyncActionOutcome = withContext(Dispatchers.Default) {
        when (val listResult = fetchVersionList(limit = 1)) {
            is VersionedBlindRelaySync.VersionListResult.Failure -> {
                NotesSyncActionOutcome.Failure(listResult.error)
            }
            is VersionedBlindRelaySync.VersionListResult.Success -> {
                if (listResult.versions.isEmpty()) {
                    probeLegacySlotOrPushFirst()
                } else {
                    pullVersionsAndPlan(
                        selectedVersions = listOf(listResult.versions.first()),
                        allowHistoricalRestore = false,
                        pushAfterAutoMerge = true,
                        sourceLabel = "云端最新快照"
                    )
                }
            }
        }
    }

    private suspend fun probeLegacySlotOrPushFirst(): NotesSyncActionOutcome {
        repo.snapshotForTransfer()
        val keyChars = keyManager.getFixedKeyChars()
        val unpacked = try {
            relayProfiles.activeConnection().use { versionedSync.initialSnapshot(it, keyChars) }
        } finally {
            keyChars.fill('\u0000')
        }
        if (unpacked != null) {
            return commitRemoteMerge(
                remoteNotes = unpacked.notes,
                remoteDeletedIds = unpacked.deletedIds,
                expiredIds = unpacked.expiredIds, elapsedTimers = unpacked.elapsedTimers,
                sourceLabel = "云端迁移快照",
                selectedVersionCount = 1,
                offerDeletedRecovery = false,
                pushAfterMerge = true,
                noticeMessage = null
            )
        }
        return pushSnapshotToCloud().fold(
            onSuccess = { pushed ->
                repo.mutationMutex.withLock {
                    NotesSyncActionOutcome.Completed(
                        message = "已首次加密上传至云端（版本 #${pushed.seq}）",
                        notes = repo.loadNotes()
                    )
                }
            },
            onFailure = { err -> NotesSyncActionOutcome.Failure(err.message ?: "首次云端同步失败") }
        )
    }

    private val history = NotesHistory(repo, keyManager, relayProfiles, versionedSync)

    suspend fun compareVersion(version: RelayApiClient.RemoteVersionMeta, historical: Boolean, unlocked: Set<String>) =
        history.compare(version, historical, unlocked)

    suspend fun pullVersionsAndPlan(
        selectedVersions: List<RelayApiClient.RemoteVersionMeta>,
        allowHistoricalRestore: Boolean,
        pushAfterAutoMerge: Boolean = false,
        reviewed: NotesVersionPreview? = null,
        sourceLabel: String = "云端历史版本",
        onProgress: (Int, Int, String) -> Unit = { _, _, _ -> }
    ): NotesSyncActionOutcome {
        if (selectedVersions.isEmpty()) return NotesSyncActionOutcome.Failure("未选择任何云端版本")
        val batch = NotesHistoryBatch()
        val pullOutcome = history.download(selectedVersions, allowHistoricalRestore, false, reviewed, batch, onProgress)
        if (batch.exceeded) return NotesSyncActionOutcome.Failure(net.zerotrust.notes.NotesVaultEncoding.LIMIT_MESSAGE)

        if (pullOutcome.blockedVersions.isNotEmpty()) {
            return NotesSyncActionOutcome.Failure(pullOutcome.blockedVersions.first().second)
        }
        if (batch.count == 0) {
            val err = pullOutcome.failedVersions.firstOrNull()?.second ?: "未能解密任何云端快照"
            return NotesSyncActionOutcome.Failure(err)
        }

        val notice = if (pullOutcome.failedVersions.isNotEmpty()) {
            "有 ${pullOutcome.failedVersions.size} 个版本解密失败已跳过，已继续解析其余 ${batch.count} 个版本"
        } else null

        val consolidated = batch.notes()
        return commitRemoteMerge(
            remoteNotes = consolidated,
            remoteDeletedIds = batch.deleted,
            expiredIds = batch.expired, elapsedTimers = batch.elapsed,
            sourceLabel = sourceLabel,
            selectedVersionCount = selectedVersions.size,
            offerDeletedRecovery = !pushAfterAutoMerge,
            pushAfterMerge = pushAfterAutoMerge,
            noticeMessage = notice
        )
    }

    internal suspend fun commitRemoteMerge(
        remoteNotes: List<SecureNote>,
        remoteDeletedIds: Set<String>,
        sourceLabel: String,
        selectedVersionCount: Int,
        offerDeletedRecovery: Boolean,
        pushAfterMerge: Boolean,
        noticeMessage: String?,
        expiredIds: Set<String> = emptySet(),
        elapsedTimers: Map<String, ElapsedTimer> = emptyMap()
    ): NotesSyncActionOutcome {
        val remoteDemos = remoteNotes.filter { LegacyDemoCleaner.isBuiltInDemoNote(it) }.map { it.id }
        val cleanRemote = remoteNotes.filterNot { LegacyDemoCleaner.isBuiltInDemoNote(it) }
        val effectiveRemoteDeleted = remoteDeletedIds + remoteDemos

        val mergeCommit = NotesBackupImportProcessor.commitRemoteMergeLocked(
            repo = repo,
            cleanRemote = cleanRemote,
            effectiveRemoteDeleted = effectiveRemoteDeleted,
            sourceLabel = sourceLabel,
            selectedVersionCount = selectedVersionCount,
            offerDeletedRecovery = offerDeletedRecovery,
            commitSyncMetaImmediately = !pushAfterMerge, expiredIds = expiredIds, elapsedTimers = elapsedTimers
        )

        return when (mergeCommit) {
            is NotesBackupImportProcessor.MergeCommitStage.PromptDeletedRecovery -> NotesSyncActionOutcome.RequiresDeletedNotesRecovery(
                session = mergeCommit.session,
                noticeMessage = noticeMessage
            )
            is NotesBackupImportProcessor.MergeCommitStage.Merged -> {
                var failed = false
                val pushSuffix = if (pushAfterMerge) {
                    pushSnapshotToCloud().fold(
                        onSuccess = { pushed ->
                            "，已同步新版本 #${pushed.seq}"
                        },
                        onFailure = { err -> failed = true; "（本地已安全合并，但云端回写失败: ${err.message}）" }
                    )
                } else ""

                val finalNotes = repo.mutationMutex.withLock { repo.loadNotes() }
                val baseMsg = if (mergeCommit.plan.conflictedCount > 0) {
                    "${sourceLabel}合并完成：共 ${finalNotes.size} 篇，自动分叉 ${mergeCommit.plan.conflictedCount} 篇冲突副本"
                } else {
                    "${sourceLabel}合并完成：共 ${finalNotes.size} 篇记事"
                }
                val finalMsg = listOfNotNull(baseMsg + pushSuffix, noticeMessage).joinToString("；")
                NotesSyncActionOutcome.Completed(
                    message = finalMsg,
                    notes = finalNotes,
                    conflictedCount = mergeCommit.plan.conflictedCount,
                    uploadFailed = failed
                )
            }
        }
    }

    suspend fun applyDeletedNotesRecovery(
        session: DeletedNotesRecoverySession,
        restoreNoteIds: Set<String>
    ): NotesSyncActionOutcome {
        return repo.mutationMutex.withLock {
            check(!repo.isLocked())
            repo.savePreOpSnapshot().getOrThrow()
            val latestLocal = repo.loadNotes()
            val expired = repo.getExpiredNoteIds() + session.expiredIds + NoteExpiry.dueIds(session.remoteNotes, repo.clock())
            val allowed = session.deletedCandidates.mapTo(hashSetOf()) { it.id } - expired
            val restoreIds = restoreNoteIds.intersect(allowed)
            val effectiveDeleted = (repo.getDeletedNoteIds() + session.remoteDeletedIds + expired) - restoreIds
            val plan = NotesMergePlanner.planMerge(
                localNotes = latestLocal,
                remoteNotes = session.remoteNotes,
                deletedIds = effectiveDeleted,
                baselineHashes = repo.getSyncBaselineHashes(),
                preserveDeletedEdits = false, expiredIds = expired, currentTimeMs = repo.clock()
            )
            repo.saveNotes(plan.mergedNotes, effectiveDeleted, expiredIds = plan.expiredIds)
            check(!repo.isLocked() && repo.getLastVaultError() == null)
            repo.mergeDeletedNoteIds(effectiveDeleted)
            repo.removeDeletedNoteIds(restoreIds)
            val current = repo.loadNotes()
            repo.saveSyncBaselineHashes(current)
            repo.preferences.setLastCloudSyncMs(System.currentTimeMillis())
            NotesSyncActionOutcome.Completed(
                message = "已恢复 ${session.selectedVersionCount} 个快照（找回 ${restoreIds.size} 篇曾删记事），共 ${current.size} 篇",
                notes = current,
                conflictedCount = plan.conflictedCount
            )
        }
    }

    suspend fun tryImportBackupOrNoteText(
        rawText: String,
        explicitPassphrase: CharArray? = null
    ): NotesImportOutcome = NotesBackupImportProcessor.tryImportBackupOrNoteText(
        repo = repo,
        keyManager = keyManager,
        rawText = rawText,
        explicitPassphrase = explicitPassphrase
    )

    suspend fun undoLastMerge(): Result<List<SecureNote>> = repo.mutationMutex.withLock {
        repo.restorePreOpSnapshot().map { repo.loadNotes() }
    }

    suspend fun recoverLockedWithZtbak(rawText: String, backupKeyChars: CharArray): Result<List<SecureNote>> =
        NotesLockedRecoveryExecutor.recoverWithZtbak(repo, rawText, backupKeyChars)

    suspend fun recoverLockedFromCloudWithKey(syncKeyChars: CharArray): Result<List<SecureNote>> =
        NotesLockedRecoveryExecutor.recoverFromCloudWithKey(
            repo = repo,
            keyManager = keyManager,
            versionedSync = versionedSync,
            relayProfiles = relayProfiles,
            syncKeyChars = syncKeyChars
        )

    private suspend fun pushSnapshotToCloud(): Result<VersionedBlindRelaySync.VersionPushResult.Success> {
        val snapshot = repo.snapshotForTransfer()
        val keyChars = keyManager.getFixedKeyChars()
        var connection: RelayConnection? = null
        return try {
            val relay = relayProfiles.activeConnection().also { connection = it }
            val plainBytes = SyncManager.serializeInnerVaultPayload(
                snapshot.notes, snapshot.deletedIds, snapshot.expiredIds
            )
            try {
                when (
                    val res = versionedSync.pushNewVersion(
                        serverBaseUrl = relay.baseUrl,
                        plainJsonBytes = plainBytes,
                        syncKeyChars = keyChars,
                        deviceId = deviceIdProvider(),
                        relayAdmissionKey = relay.admissionKey
                    )
                ) {
                    is VersionedBlindRelaySync.VersionPushResult.Success -> {
                        repo.mutationMutex.withLock {
                            check(!repo.isLocked())
                            repo.saveSyncBaselineHashes(snapshot.notes)
                            repo.preferences.setLastCloudSyncMs(res.serverTime)
                        }
                        Result.success(res)
                    }
                    is VersionedBlindRelaySync.VersionPushResult.Failure -> {
                        Result.failure(IllegalStateException(res.error))
                    }
                }
            } finally {
                Arrays.fill(plainBytes, 0.toByte())
            }
        } finally {
            Arrays.fill(keyChars, '\u0000')
            connection?.close()
        }
    }
}
