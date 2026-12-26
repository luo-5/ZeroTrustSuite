package net.zerotrust.notes.sync

import android.content.Context
import android.os.Build
import kotlinx.coroutines.sync.withLock
import net.zerotrust.notes.LegacyDemoCleaner
import net.zerotrust.notes.NotesBackupKeyManager
import net.zerotrust.notes.NotesCloudSyncManager
import net.zerotrust.notes.NotesVaultRepository
import net.zerotrust.notes.SecureNote
import net.zerotrust.notes.SyncManager
import net.zerotrust.sync.LegacyEnvelopeDecoder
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

    suspend fun syncNow(): NotesSyncActionOutcome {
        return when (val listResult = fetchVersionList(limit = 1)) {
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
        val keyChars = keyManager.getFixedKeyChars()
        var connection: RelayConnection? = null
        return try {
            val relay = relayProfiles.activeConnection().also { connection = it }
            when (
                val legacyPull = RelayApiClient.pullPacket(
                    serverBaseUrl = relay.baseUrl,
                    namespace = SyncNamespace.SECURE_NOTES,
                    syncKeyChars = keyChars,
                    relayAdmissionKey = relay.admissionKey
                )
            ) {
                is RelayApiClient.PullOutcome.EmptyVault -> {
                    val snapshotToPush = repo.mutationMutex.withLock {
                        repo.loadNotes().filterNot { LegacyDemoCleaner.isBuiltInDemoNote(it) }
                    }
                    pushSnapshotToCloud(snapshotToPush).fold(
                        onSuccess = { pushed ->
                            repo.mutationMutex.withLock {
                                repo.saveSyncBaselineHashes(snapshotToPush)
                                NotesSyncActionOutcome.Completed(
                                    message = "已首次加密上传至云端（版本 #${pushed.seq}）",
                                    notes = repo.loadNotes()
                                )
                            }
                        },
                        onFailure = { err -> NotesSyncActionOutcome.Failure(err.message ?: "首次云端同步失败") }
                    )
                }
                is RelayApiClient.PullOutcome.Failure -> {
                    NotesSyncActionOutcome.Failure("探测旧版云端空间失败，已中止推送: ${legacyPull.error.message}")
                }
                is RelayApiClient.PullOutcome.Success -> {
                    val unpacked = try {
                        LegacyEnvelopeDecoder.decode(
                            rawJsonOrArmored = legacyPull.packetJson,
                            syncKeyChars = keyChars,
                            expectedNamespace = SyncNamespace.SECURE_NOTES
                        ).use { decoded -> SyncManager.parseInnerVaultPayload(decoded.plainJsonBytes) }
                    } catch (e: Exception) {
                        return NotesSyncActionOutcome.Failure("云端密文解密失败（请检查多端同步密钥是否一致）: ${e.message}")
                    }
                    commitRemoteMerge(
                        remoteNotes = unpacked.notes,
                        remoteDeletedIds = unpacked.deletedIds,
                        sourceLabel = "云端迁移快照",
                        selectedVersionCount = 1,
                        offerDeletedRecovery = false,
                        pushAfterMerge = true,
                        noticeMessage = null
                    )
                }
            }
        } finally {
            Arrays.fill(keyChars, '\u0000')
            connection?.close()
        }
    }

    suspend fun pullVersionsAndPlan(
        selectedVersions: List<RelayApiClient.RemoteVersionMeta>,
        allowHistoricalRestore: Boolean,
        pushAfterAutoMerge: Boolean = false,
        sourceLabel: String = "云端历史版本",
        onProgress: (Int, Int, String) -> Unit = { _, _, _ -> }
    ): NotesSyncActionOutcome {
        if (selectedVersions.isEmpty()) return NotesSyncActionOutcome.Failure("未选择任何云端版本")
        val keyChars = keyManager.getFixedKeyChars()
        var connection: RelayConnection? = null
        val snapshots = mutableListOf<NotesMergePlanner.VersionNotesSnapshot>()
        val remoteDeletedIds = LinkedHashSet<String>()

        val pullOutcome = try {
            val relay = relayProfiles.activeConnection().also { connection = it }
            versionedSync.pullLatestOrHistoricalVersions(
                serverBaseUrl = relay.baseUrl,
                syncKeyChars = keyChars,
                selectedVersions = selectedVersions,
                allowHistoricalRestore = allowHistoricalRestore,
                updateWatermark = true,
                relayAdmissionKey = relay.admissionKey,
                onProgress = onProgress
            ) { decrypted ->
                val ts = if (decrypted.clientTime > 0L) decrypted.clientTime else decrypted.serverTime
                snapshots.add(
                    NotesMergePlanner.VersionNotesSnapshot(
                        versionId = decrypted.versionId,
                        versionTimestamp = ts,
                        notes = decrypted.snapshot.notes
                    )
                )
                remoteDeletedIds.addAll(decrypted.snapshot.deletedIds)
            }
        } finally {
            Arrays.fill(keyChars, '\u0000')
            connection?.close()
        }

        if (pullOutcome.blockedVersions.isNotEmpty()) {
            return NotesSyncActionOutcome.Failure(pullOutcome.blockedVersions.first().second)
        }
        if (snapshots.isEmpty()) {
            val err = pullOutcome.failedVersions.firstOrNull()?.second ?: "未能解密任何云端快照"
            return NotesSyncActionOutcome.Failure(err)
        }

        val notice = if (pullOutcome.failedVersions.isNotEmpty()) {
            "有 ${pullOutcome.failedVersions.size} 个版本解密失败已跳过，已继续解析其余 ${snapshots.size} 个版本"
        } else null

        val consolidated = NotesMergePlanner.consolidateVersionSnapshots(snapshots)
        return commitRemoteMerge(
            remoteNotes = consolidated,
            remoteDeletedIds = remoteDeletedIds,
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
        noticeMessage: String?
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
            commitSyncMetaImmediately = !pushAfterMerge
        )

        return when (mergeCommit) {
            is NotesBackupImportProcessor.MergeCommitStage.PromptDeletedRecovery -> NotesSyncActionOutcome.RequiresDeletedNotesRecovery(
                session = mergeCommit.session,
                noticeMessage = noticeMessage
            )
            is NotesBackupImportProcessor.MergeCommitStage.Merged -> {
                val pushSuffix = if (pushAfterMerge) {
                    pushSnapshotToCloud(mergeCommit.plan.mergedNotes, mergeCommit.allDeleted).fold(
                        onSuccess = { pushed ->
                            repo.mutationMutex.withLock {
                                repo.saveSyncBaselineHashes(mergeCommit.plan.mergedNotes)
                            }
                            "，已同步新版本 #${pushed.seq}"
                        },
                        onFailure = { err -> "（本地已安全合并，但云端回写失败: ${err.message}）" }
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
                    conflictedCount = mergeCommit.plan.conflictedCount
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
            val effectiveDeleted = (repo.getDeletedNoteIds() + session.remoteDeletedIds) - restoreNoteIds
            val latestLocal = repo.loadNotes()
            val plan = NotesMergePlanner.planMerge(
                localNotes = latestLocal,
                remoteNotes = session.remoteNotes,
                deletedIds = effectiveDeleted,
                baselineHashes = repo.getSyncBaselineHashes(),
                preserveDeletedEdits = false
            )
            repo.saveNotes(plan.mergedNotes)
            check(!repo.isLocked() && repo.getLastVaultError() == null)
            repo.mergeDeletedNoteIds(effectiveDeleted)
            repo.removeDeletedNoteIds(restoreNoteIds)
            repo.saveSyncBaselineHashes(plan.mergedNotes)
            repo.preferences.setLastCloudSyncMs(System.currentTimeMillis())
            NotesSyncActionOutcome.Completed(
                message = "已恢复 ${session.selectedVersionCount} 个快照（找回 ${restoreNoteIds.size} 篇曾删记事），共 ${plan.mergedNotes.size} 篇",
                notes = plan.mergedNotes,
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

    private suspend fun pushSnapshotToCloud(
        notes: List<SecureNote>,
        deletedIds: Set<String> = repo.getDeletedNoteIds()
    ): Result<VersionedBlindRelaySync.VersionPushResult.Success> {
        val keyChars = keyManager.getFixedKeyChars()
        var connection: RelayConnection? = null
        return try {
            val relay = relayProfiles.activeConnection().also { connection = it }
            val cleanNotes = notes.filterNot { LegacyDemoCleaner.isBuiltInDemoNote(it) }
            val plainBytes = SyncManager.serializeInnerVaultPayload(cleanNotes, deletedIds)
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
                        repo.preferences.setLastCloudSyncMs(res.serverTime)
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
