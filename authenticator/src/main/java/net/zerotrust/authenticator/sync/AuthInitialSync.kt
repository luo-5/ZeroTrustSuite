package net.zerotrust.authenticator.sync

import net.zerotrust.authenticator.AccountStorage
import net.zerotrust.authenticator.EncryptedBackupManager
import net.zerotrust.authenticator.sync.AuthSyncCoordinator.SyncActionOutcome
import net.zerotrust.sync.VersionedBlindRelaySync

internal suspend fun AuthSyncCoordinator.syncInitialSlot(
    storage: AccountStorage,
    versionedSync: VersionedBlindRelaySync<EncryptedBackupManager.UnpackedBackup>
): SyncActionOutcome {
    check(!storage.isLocked())
    val keyChars = getSyncKeyStore().getOrCreateKeyChars()
    val packet = try {
        relayProfiles.activeConnection().use { versionedSync.initialSnapshot(it, keyChars) }
    } finally {
        keyChars.fill('\u0000')
    }
    if (packet != null) {
        return planLocalAndFinishOrPrompt(
            packet.accounts, packet.deletedTombstones, "云端迁移快照",
            pushAfterAutoMerge = true, migrateSlot = true
        )
    }
    return pushCurrentSnapshot().fold(
        onSuccess = { pushed ->
            SyncActionOutcome.Completed("已首次加密上传至云端（版本 #${pushed.seq}）", storage.loadAccounts())
        },
        onFailure = { SyncActionOutcome.Failure(it.message ?: "首次云端同步失败") }
    )
}
