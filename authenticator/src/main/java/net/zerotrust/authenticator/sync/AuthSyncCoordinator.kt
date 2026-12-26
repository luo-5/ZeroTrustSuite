package net.zerotrust.authenticator.sync

import android.content.Context
import android.os.Build
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import net.zerotrust.authenticator.AccountStorage
import net.zerotrust.authenticator.BackupKeyManager
import net.zerotrust.authenticator.CloudSyncManager
import net.zerotrust.authenticator.EncryptedBackupManager
import net.zerotrust.authenticator.TotpAccount
import net.zerotrust.crypto.SyncKeyUnavailableException
import net.zerotrust.authenticator.AuthSecurityPreferences
import net.zerotrust.sync.RelayConnection
import net.zerotrust.sync.RelayProfileStore
import net.zerotrust.sync.RelayApiClient
import net.zerotrust.sync.RollbackStateStore
import net.zerotrust.sync.SyncNamespace
import net.zerotrust.sync.VersionedBlindRelaySync
import java.util.Arrays

/**
 * 身份验证器统一同步与合并协调器：
 * 让云端版本同步、本地 `.ztbak` 导入、NFC 紧凑金库导入全部共用统一的
 * `PreOpSnapshotStore` 操作前快照备份 + `PullMergePlanner` 冲突对比合并管线，并支持一键撤销。
 */
class AuthSyncCoordinator(
    private val context: Context,
    private val storage: AccountStorage
) {
    private val appContext = context.applicationContext
    private val keyManager = BackupKeyManager(appContext)
    private val rollbackStore: RollbackStateStore = CloudSyncManager.createRollbackStore(appContext)
    private val versionedSync: VersionedBlindRelaySync<EncryptedBackupManager.UnpackedBackup> =
        CloudSyncManager.createVersionedSync(rollbackStore)

    data class PendingMergeSession(
        val sourceLabel: String,
        val crossConflicts: List<PullMergePlanner.CrossVersionConflict>,
        val autoResolvedCandidates: List<TotpAccount>,
        val remoteTombstones: Set<String> = emptySet(),
        val pushMergedToCloudAfterApply: Boolean = false,
        val localAtPlan: List<TotpAccount>? = null
    ) {
        val remoteDeletions = if (pushMergedToCloudAfterApply) {
            val candidates = autoResolvedCandidates + crossConflicts.flatMap { c -> c.variants.map { it.account } }
            PullMergePlanner.remoteDeletions(localAtPlan.orEmpty(), candidates, remoteTombstones)
        } else emptyList()
    }

    sealed interface SyncActionOutcome {
        data class Completed(
            val message: String,
            val accounts: List<TotpAccount>,
            val uploadFailed: Boolean = false
        ) : SyncActionOutcome

        data class RequiresConflictResolution(
            val session: PendingMergeSession,
            val noticeMessage: String? = null
        ) : SyncActionOutcome

        data class Failure(val message: String) : SyncActionOutcome
    }

    val relayProfiles = RelayProfileStore.create(
        appContext, SyncNamespace.AUTHENTICATOR, AuthSecurityPreferences.PREFS_SECURITY,
        checkNotNull(storage.v2KeyStoreManager), CloudSyncManager.legacyServerUrl(appContext),
        storage.securityPrefs::hasRelayAdmissionKey, storage.securityPrefs::getRelayAdmissionKeyChars
    )

    fun getServerUrl(): String = relayProfiles.displayProfile()?.baseUrl.orEmpty()
    fun hasRelayAdmissionKey(): Boolean = relayProfiles.displayProfile()?.hasAdmissionKey == true
    fun getSyncKeyStore() = keyManager.syncKeyStore

    fun getHighWaterSeq(): Long {
        val keyChars = try {
            keyManager.getFixedKeyChars()
        } catch (_: SyncKeyUnavailableException) {
            return 0L
        }
        return try {
            CloudSyncManager.readHighWaterSeq(rollbackStore.forRelay(SyncNamespace.AUTHENTICATOR, getServerUrl()), keyChars)
        } catch (_: Exception) {
            // The settings screen must still open if the previous endpoint is no longer usable.
            0L
        } finally {
            Arrays.fill(keyChars, '\u0000')
        }
    }

    suspend fun recoverLockedWithZtbak(rawJsonOrArmored: String, backupKeyChars: CharArray): Result<List<TotpAccount>> =
        AuthLockedRecoveryExecutor.recoverWithZtbak(storage, rawJsonOrArmored, backupKeyChars)

    suspend fun recoverLockedFromCloudWithKey(syncKeyChars: CharArray): Result<List<TotpAccount>> =
        AuthLockedRecoveryExecutor.recoverFromCloudWithKey(
            storage = storage,
            keyManager = keyManager,
            versionedSync = versionedSync,
            relayProfiles = relayProfiles,
            syncKeyChars = syncKeyChars
        )

    suspend fun fetchVersionList(limit: Int = 20): VersionedBlindRelaySync.VersionListResult {
        if (storage.isLocked()) {
            return VersionedBlindRelaySync.VersionListResult.Failure("金库已锁定，禁止访问云端列表")
        }
        val keyChars = try {
            keyManager.getFixedKeyChars()
        } catch (e: SyncKeyUnavailableException) {
            return VersionedBlindRelaySync.VersionListResult.Failure(e.message ?: "同步密钥暂不可用")
        }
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

    suspend fun pushCurrentSnapshot(): Result<VersionedBlindRelaySync.VersionPushResult.Success> {
        if (storage.isLocked()) {
            return Result.failure(SecurityException("金库处于锁定状态，禁止上传快照"))
        }
        val keyChars = try {
            keyManager.getFixedKeyChars()
        } catch (e: SyncKeyUnavailableException) {
            return Result.failure(e)
        }
        var connection: RelayConnection? = null
        return try {
            val relay = relayProfiles.activeConnection().also { connection = it }
            val latestAccounts = storage.loadAccounts()
            check(storage.hasUnlockedVault())
            val tombstones = storage.securityPrefs.getDeletedTombstones()
            val plainBytes = EncryptedBackupManager.serializeInnerSnapshot(latestAccounts, tombstones)
            try {
                when (
                    val res = versionedSync.pushNewVersion(
                        serverBaseUrl = relay.baseUrl,
                        plainJsonBytes = plainBytes,
                        syncKeyChars = keyChars,
                        deviceId = "${Build.MANUFACTURER}-${Build.MODEL}".take(48),
                        relayAdmissionKey = relay.admissionKey
                    )
                ) {
                    is VersionedBlindRelaySync.VersionPushResult.Success -> {
                        storage.securityPrefs.setLastCloudSyncMs(res.serverTime)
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

    suspend fun syncNow(): SyncActionOutcome = withContext(Dispatchers.Default) {
        when (val listResult = fetchVersionList(limit = 1)) {
            is VersionedBlindRelaySync.VersionListResult.Failure -> {
                SyncActionOutcome.Failure(listResult.error)
            }
            is VersionedBlindRelaySync.VersionListResult.Success -> {
                if (listResult.versions.isEmpty()) {
                    syncInitialSlot(storage, versionedSync)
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

    suspend fun pullVersionsAndPlan(
        selectedVersions: List<RelayApiClient.RemoteVersionMeta>,
        allowHistoricalRestore: Boolean,
        pushAfterAutoMerge: Boolean = false,
        sourceLabel: String = "云端历史版本",
        onProgress: (Int, Int, String) -> Unit = { _, _, _ -> }
    ): SyncActionOutcome {
        if (storage.isLocked()) {
            return SyncActionOutcome.Failure("金库处于锁定状态，禁止拉取与合并")
        }
        if (selectedVersions.isEmpty()) {
            return SyncActionOutcome.Failure("未选择任何云端版本")
        }
        val keyChars = try {
            keyManager.getFixedKeyChars()
        } catch (e: SyncKeyUnavailableException) {
            return SyncActionOutcome.Failure(e.message ?: "同步密钥暂不可用")
        }
        var connection: RelayConnection? = null
        val snapshots = mutableListOf<PullMergePlanner.VersionAccountsSnapshot>()
        val remoteTombstones = mutableSetOf<String>()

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
                    PullMergePlanner.VersionAccountsSnapshot(
                        versionId = decrypted.versionId,
                        versionTimestamp = ts,
                        accounts = decrypted.snapshot.accounts
                    )
                )
                remoteTombstones.addAll(decrypted.snapshot.deletedTombstones)
                remoteTombstones.addAll(decrypted.legacyOuterTombstones)
            }
        } finally {
            Arrays.fill(keyChars, '\u0000')
            connection?.close()
        }

        if (pullOutcome.blockedVersions.isNotEmpty()) {
            return SyncActionOutcome.Failure(pullOutcome.blockedVersions.first().second)
        }
        if (snapshots.isEmpty()) {
            val err = pullOutcome.failedVersions.firstOrNull()?.second ?: "未能解密任何云端快照"
            return SyncActionOutcome.Failure(err)
        }

        val notice = if (pullOutcome.failedVersions.isNotEmpty()) {
            "有 ${pullOutcome.failedVersions.size} 个版本解密失败已跳过，已继续解析其余 ${snapshots.size} 个版本"
        } else null

        val crossPlan = PullMergePlanner.planCrossVersion(snapshots)
        if (crossPlan.conflicts.isNotEmpty()) {
            return SyncActionOutcome.RequiresConflictResolution(
                session = PendingMergeSession(
                    sourceLabel = sourceLabel,
                    crossConflicts = crossPlan.conflicts,
                    autoResolvedCandidates = crossPlan.autoResolved,
                    localAtPlan = storage.loadAccounts(),
                    remoteTombstones = remoteTombstones,
                    pushMergedToCloudAfterApply = pushAfterAutoMerge
                ),
                noticeMessage = notice
            )
        }

        return planLocalAndFinishOrPrompt(
            candidates = crossPlan.autoResolved,
            remoteTombstones = remoteTombstones,
            sourceLabel = sourceLabel,
            pushAfterAutoMerge = pushAfterAutoMerge,
            noticeMessage = notice
        )
    }

    suspend fun importZtbakText(rawJsonOrArmored: String): SyncActionOutcome {
        if (storage.isLocked()) {
            return SyncActionOutcome.Failure("金库处于锁定状态，请通过锁屏恢复入口导入备份")
        }
        val keyChars = try {
            keyManager.getFixedKeyChars()
        } catch (e: SyncKeyUnavailableException) {
            return SyncActionOutcome.Failure(e.message ?: "同步密钥暂不可用")
        }
        val unpacked = try {
            EncryptedBackupManager.decryptFromJson(rawJsonOrArmored, keyChars)
        } catch (e: Exception) {
            return SyncActionOutcome.Failure("解密失败: ${e.message ?: "备份文件与当前同步密钥不匹配"}")
        } finally {
            Arrays.fill(keyChars, '\u0000')
        }
        return planLocalAndFinishOrPrompt(
            candidates = unpacked.accounts,
            remoteTombstones = unpacked.deletedTombstones,
            sourceLabel = "本地 .ztbak 备份",
            pushAfterAutoMerge = false
        )
    }

    suspend fun importNfcCompactAccounts(incomingAccounts: List<TotpAccount>): SyncActionOutcome {
        if (storage.isLocked()) {
            return SyncActionOutcome.Failure("金库处于锁定状态，禁止写入账号")
        }
        if (incomingAccounts.isEmpty()) {
            return SyncActionOutcome.Failure("NFC 卡片中不包含有效 2FA 账号")
        }
        return planLocalAndFinishOrPrompt(
            candidates = incomingAccounts,
            remoteTombstones = emptySet(),
            sourceLabel = "NFC 离线紧凑备份",
            pushAfterAutoMerge = false
        )
    }

    suspend fun applyResolvedMerge(
        session: PendingMergeSession,
        toAdd: List<TotpAccount>,
        toUpdate: List<TotpAccount>,
        toRestore: List<TotpAccount>
    ): SyncActionOutcome {
        if (storage.isLocked()) {
            return SyncActionOutcome.Failure("金库处于锁定状态，拒绝合并写盘")
        }
        val mergeRes = storage.applyResolvedMerge(
            toAdd, toUpdate, toRestore, session.localAtPlan, session.remoteTombstones,
            session.remoteDeletions.mapTo(hashSetOf()) { it.id }, twoWaySync = session.pushMergedToCloudAfterApply
        )
        var failed = false
        val syncNote = if (session.pushMergedToCloudAfterApply) {
            pushCurrentSnapshot().fold(
                onSuccess = { pushed -> "，已回写云端版本 #${pushed.seq}" },
                onFailure = { err -> failed = true; "（本地已更新，但云端回写失败: ${err.message}）" }
            )
        } else {
            storage.securityPrefs.setLastCloudSyncMs(System.currentTimeMillis())
            ""
        }
        return SyncActionOutcome.Completed(
            message = "${session.sourceLabel}合并完成：新增 ${mergeRes.addedCount}，更新 ${mergeRes.updatedCount}，恢复 ${mergeRes.restoredCount}$syncNote",
            accounts = storage.loadAccounts(), uploadFailed = failed
        )
    }

    suspend fun undoLastMerge(): Result<List<TotpAccount>> {
        return storage.restorePreOpSnapshot().map {
            storage.loadAccounts()
        }
    }

    internal suspend fun planLocalAndFinishOrPrompt(
        candidates: List<TotpAccount>,
        remoteTombstones: Set<String>,
        sourceLabel: String,
        pushAfterAutoMerge: Boolean,
        noticeMessage: String? = null,
        migrateSlot: Boolean = false
    ): SyncActionOutcome {
        val localAccounts = storage.loadAccounts()
        val localTombstones = storage.securityPrefs.getDeletedTombstones()
        val normalizedRemote = remoteTombstones.map(TotpAccount::normalizeTombstoneToken).toSet()
        val mergedTombstones = localTombstones + normalizedRemote
        val localPlan = PullMergePlanner.planAgainstLocal(
            cloudCandidates = candidates,
            localAccounts = localAccounts,
            localTombstones = mergedTombstones
        )
        val remoteDeletes = pushAfterAutoMerge &&
            PullMergePlanner.remoteDeletions(localAccounts, candidates, normalizedRemote).isNotEmpty()
        if (remoteDeletes || localPlan.localConflicts.isNotEmpty() || localPlan.previouslyDeleted.isNotEmpty()) {
            return SyncActionOutcome.RequiresConflictResolution(
                session = PendingMergeSession(
                    sourceLabel = sourceLabel,
                    crossConflicts = emptyList(),
                    autoResolvedCandidates = candidates,
                    localAtPlan = localAccounts,
                    remoteTombstones = remoteTombstones,
                    pushMergedToCloudAfterApply = pushAfterAutoMerge
                ),
                noticeMessage = noticeMessage
            )
        }

        val order = if (pushAfterAutoMerge && PullMergePlanner.newerOrder(candidates, localAccounts).isNotEmpty()) {
            candidates
        } else emptyList()
        val mergeRes = if (localPlan.toAdd.isNotEmpty() || mergedTombstones != localTombstones || order.isNotEmpty()) {
            storage.applyResolvedMerge(
                localPlan.toAdd, emptyList(), emptyList(), localAccounts, normalizedRemote,
                twoWaySync = pushAfterAutoMerge, remoteOrder = order
            )
        } else {
            AccountStorage.ResolvedMergeResult(0, 0, 0)
        }
        val refreshed = storage.loadAccounts()

        val needsUpload = PullMergePlanner.needsUpload(refreshed, candidates) ||
            normalizedRemote != storage.securityPrefs.getDeletedTombstones()
        var failed = false
        val pushedNote = if (pushAfterAutoMerge && (needsUpload || migrateSlot)) {
            pushCurrentSnapshot().fold(
                onSuccess = { pushed -> "，并同步新版本 #${pushed.seq}" },
                onFailure = { err -> failed = true; "（云端回写失败: ${err.message}）" }
            )
        } else {
            storage.securityPrefs.setLastCloudSyncMs(System.currentTimeMillis())
            ""
        }

        return SyncActionOutcome.Completed(
            message = "${sourceLabel}合并完成：新增 ${mergeRes.addedCount}，跳过 ${localPlan.skippedIdentical.size} 个相同账号$pushedNote",
            accounts = storage.loadAccounts(), uploadFailed = failed
        )
    }
}
