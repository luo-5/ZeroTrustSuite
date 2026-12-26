package net.zerotrust.notes.sync

import net.zerotrust.notes.NotesBackupKeyManager
import net.zerotrust.notes.NotesVaultRepository
import net.zerotrust.notes.SecureNote
import net.zerotrust.notes.SyncManager
import net.zerotrust.sync.VersionedBlindRelaySync
import java.util.Arrays

internal object NotesLockedRecoveryExecutor {

    suspend fun recoverWithZtbak(
        repo: NotesVaultRepository,
        rawJsonOrArmored: String,
        backupKeyChars: CharArray
    ): Result<List<SecureNote>> {
        val cleanKey = backupKeyChars.clone()
        return try {
            val unpacked = SyncManager.importArmoredBackupWithMetadata(rawJsonOrArmored, cleanKey)
            val recovered = repo.recoverVaultFromLockedState(
                notes = unpacked.notes,
                tombstones = unpacked.deletedIds
            )
            Result.success(recovered)
        } catch (e: Exception) {
            Result.failure(e)
        } finally {
            Arrays.fill(cleanKey, '\u0000')
            Arrays.fill(backupKeyChars, '\u0000')
        }
    }

    suspend fun recoverFromCloudWithKey(
        repo: NotesVaultRepository,
        keyManager: NotesBackupKeyManager,
        versionedSync: VersionedBlindRelaySync<SyncManager.UnpackedVaultData>,
        serverUrl: String,
        syncKeyChars: CharArray
    ): Result<List<SecureNote>> {
        val keyClone = syncKeyChars.clone()
        val admissionChars = repo.preferences.getRelayAdmissionKeyChars()
        return try {
            val versionsRes = versionedSync.listRecentVersions(
                serverBaseUrl = serverUrl,
                syncKeyChars = keyClone,
                limit = 5,
                relayAdmissionKey = admissionChars
            )
            val versions = when (versionsRes) {
                is VersionedBlindRelaySync.VersionListResult.Success -> versionsRes.versions
                is VersionedBlindRelaySync.VersionListResult.Failure -> {
                    return Result.failure(IllegalStateException(versionsRes.error))
                }
            }
            if (versions.isEmpty()) {
                return Result.failure(IllegalStateException("云端未发现可用加密版本，已拒绝覆盖本地锁定金库"))
            }

            var recoveredNotes: List<SecureNote>? = null
            val remoteDeletedIds = mutableSetOf<String>()
            val pullOutcome = versionedSync.pullLatestOrHistoricalVersions(
                serverBaseUrl = serverUrl,
                syncKeyChars = keyClone,
                selectedVersions = listOf(versions.first()),
                allowHistoricalRestore = true,
                updateWatermark = true,
                relayAdmissionKey = admissionChars
            ) { decrypted ->
                recoveredNotes = decrypted.snapshot.notes
                remoteDeletedIds.addAll(decrypted.snapshot.deletedIds)
            }

            if (pullOutcome.blockedVersions.isNotEmpty()) {
                return Result.failure(SecurityException(pullOutcome.blockedVersions.first().second))
            }
            val finalNotes = recoveredNotes
                ?: return Result.failure(
                    SecurityException(
                        pullOutcome.failedVersions.firstOrNull()?.second
                            ?: "同步密钥与云端密文不匹配，解密失败"
                    )
                )

            if (!keyManager.syncKeyStore.saveKey(keyClone)) {
                return Result.failure(IllegalStateException("同步密钥保存失败，未覆盖本地金库"))
            }
            val recovered = repo.recoverVaultFromLockedState(
                notes = finalNotes,
                tombstones = remoteDeletedIds
            )
            Result.success(recovered)
        } catch (e: Exception) {
            Result.failure(e)
        } finally {
            Arrays.fill(keyClone, '\u0000')
            Arrays.fill(syncKeyChars, '\u0000')
            admissionChars?.let { Arrays.fill(it, '\u0000') }
        }
    }
}
