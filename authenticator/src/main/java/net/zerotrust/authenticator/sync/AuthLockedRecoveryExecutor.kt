package net.zerotrust.authenticator.sync

import net.zerotrust.authenticator.AccountStorage
import net.zerotrust.authenticator.BackupKeyManager
import net.zerotrust.authenticator.EncryptedBackupManager
import net.zerotrust.authenticator.TotpAccount
import net.zerotrust.sync.VersionedBlindRelaySync
import java.util.Arrays

internal object AuthLockedRecoveryExecutor {

    suspend fun recoverWithZtbak(
        storage: AccountStorage,
        rawJsonOrArmored: String,
        backupKeyChars: CharArray
    ): Result<List<TotpAccount>> {
        val cleanKey = backupKeyChars.clone()
        return try {
            val unpacked = EncryptedBackupManager.decryptFromJson(rawJsonOrArmored, cleanKey)
            val recovered = storage.recoverVaultFromLockedState(
                accounts = unpacked.accounts,
                tombstones = unpacked.deletedTombstones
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
        storage: AccountStorage,
        keyManager: BackupKeyManager,
        versionedSync: VersionedBlindRelaySync<EncryptedBackupManager.UnpackedBackup>,
        relayProfiles: net.zerotrust.sync.RelayProfileStore,
        syncKeyChars: CharArray
    ): Result<List<TotpAccount>> {
        val keyClone = syncKeyChars.clone()
        var connection: net.zerotrust.sync.RelayConnection? = null
        return try {
            val relay = relayProfiles.activeConnection().also { connection = it }
            val versionsRes = versionedSync.listRecentVersions(
                serverBaseUrl = relay.baseUrl,
                syncKeyChars = keyClone,
                limit = 5,
                relayAdmissionKey = relay.admissionKey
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

            var recoveredAccounts: List<TotpAccount>? = null
            val remoteTombstones = mutableSetOf<String>()
            val pullOutcome = versionedSync.pullLatestOrHistoricalVersions(
                serverBaseUrl = relay.baseUrl,
                syncKeyChars = keyClone,
                selectedVersions = listOf(versions.first()),
                allowHistoricalRestore = true,
                updateWatermark = true,
                relayAdmissionKey = relay.admissionKey
            ) { decrypted ->
                recoveredAccounts = decrypted.snapshot.accounts
                remoteTombstones.addAll(decrypted.snapshot.deletedTombstones)
                remoteTombstones.addAll(decrypted.legacyOuterTombstones)
            }

            if (pullOutcome.blockedVersions.isNotEmpty()) {
                return Result.failure(SecurityException(pullOutcome.blockedVersions.first().second))
            }
            val finalAccounts = recoveredAccounts
                ?: return Result.failure(
                    SecurityException(
                        pullOutcome.failedVersions.firstOrNull()?.second
                            ?: "同步密钥与云端密文不匹配，解密失败"
                    )
                )

            if (!keyManager.syncKeyStore.saveKey(keyClone)) {
                return Result.failure(IllegalStateException("同步密钥保存失败，未覆盖本地金库"))
            }
            val recovered = storage.recoverVaultFromLockedState(
                accounts = finalAccounts,
                tombstones = remoteTombstones
            )
            Result.success(recovered)
        } catch (e: Exception) {
            Result.failure(e)
        } finally {
            Arrays.fill(keyClone, '\u0000')
            Arrays.fill(syncKeyChars, '\u0000')
            connection?.close()
        }
    }
}
