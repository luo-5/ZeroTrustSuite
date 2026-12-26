package net.zerotrust.notes

import android.content.Context
import net.zerotrust.crypto.SyncKeyStore
import net.zerotrust.sync.RelayApiClient
import net.zerotrust.sync.RollbackStateStore
import net.zerotrust.sync.SyncNamespace
import net.zerotrust.sync.VersionedBlindRelaySync

/**
 * 零信任私密笔记盲存储中继客户端与版本同步工厂（全面委托至 :core-sync）
 */
object NotesCloudSyncManager {
    val DEFAULT_SERVER_URL: String = SyncNamespace.SECURE_NOTES.defaultBaseUrl

    fun getServerUrl(context: Context): String {
        return RelayApiClient.getConfiguredServerUrl(
            context = context,
            prefsName = NotesBackupKeyManager.PREFS_NAME,
            defaultUrl = DEFAULT_SERVER_URL
        )
    }

    fun setServerUrl(context: Context, customUrl: String): Result<String> {
        return RelayApiClient.setConfiguredServerUrl(
            context = context,
            prefsName = NotesBackupKeyManager.PREFS_NAME,
            newUrl = customUrl,
            defaultUrl = DEFAULT_SERVER_URL
        )
    }

    fun resetServerUrl(context: Context): String {
        setServerUrl(context, "")
        return DEFAULT_SERVER_URL
    }

    fun createRollbackStore(context: Context): RollbackStateStore =
        RollbackStateStore.createForRelay(context, SyncNamespace.SECURE_NOTES, getServerUrl(context))

    fun createVersionedSync(
        rollbackStore: RollbackStateStore
    ): VersionedBlindRelaySync<SyncManager.UnpackedVaultData> {
        return VersionedBlindRelaySync(
            namespace = SyncNamespace.SECURE_NOTES,
            rollbackStore = rollbackStore,
            decodeJsonSnapshot = { plainBytes ->
                SyncManager.parseInnerVaultPayload(plainBytes)
            },
            userAgent = SyncNamespace.DEFAULT_USER_AGENT
        )
    }

    fun readHighWaterSeq(rollbackStore: RollbackStateStore, syncKeyChars: CharArray): Long {
        if (syncKeyChars.isEmpty()) return 0L
        val vaultId = SyncKeyStore.deriveVaultId(syncKeyChars, SyncNamespace.SECURE_NOTES.wireValue)
        return rollbackStore.getState(SyncNamespace.SECURE_NOTES, vaultId).highWaterSeq
    }
}
