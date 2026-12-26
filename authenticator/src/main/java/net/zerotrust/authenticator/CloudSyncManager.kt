package net.zerotrust.authenticator

import android.content.Context
import net.zerotrust.crypto.SyncKeyStore
import net.zerotrust.sync.RelayApiClient
import net.zerotrust.sync.RollbackStateStore
import net.zerotrust.sync.SyncNamespace
import net.zerotrust.sync.VersionedBlindRelaySync

/**
 * 身份验证器零知识盲存储中继客户端与版本同步工厂（委托至 :core-sync）
 */
object CloudSyncManager {
    val DEFAULT_SERVER_URL: String = SyncNamespace.AUTHENTICATOR.defaultBaseUrl

    fun getServerUrl(context: Context): String {
        return RelayApiClient.getConfiguredServerUrl(
            context = context,
            prefsName = BackupKeyManager.PREFS_NAME,
            defaultUrl = DEFAULT_SERVER_URL
        )
    }

    fun setServerUrl(context: Context, customUrl: String): Result<String> {
        return RelayApiClient.setConfiguredServerUrl(
            context = context,
            prefsName = BackupKeyManager.PREFS_NAME,
            newUrl = customUrl,
            defaultUrl = DEFAULT_SERVER_URL
        )
    }

    fun resetServerUrl(context: Context): String {
        setServerUrl(context, "")
        return DEFAULT_SERVER_URL
    }

    fun createRollbackStore(context: Context): RollbackStateStore =
        RollbackStateStore.createForRelay(context, SyncNamespace.AUTHENTICATOR, getServerUrl(context))

    fun createVersionedSync(
        rollbackStore: RollbackStateStore
    ): VersionedBlindRelaySync<EncryptedBackupManager.UnpackedBackup> {
        return VersionedBlindRelaySync(
            namespace = SyncNamespace.AUTHENTICATOR,
            rollbackStore = rollbackStore,
            decodeJsonSnapshot = { plainBytes ->
                EncryptedBackupManager.parseInnerSnapshot(plainBytes)
            },
            userAgent = SyncNamespace.DEFAULT_USER_AGENT
        )
    }

    fun readHighWaterSeq(rollbackStore: RollbackStateStore, syncKeyChars: CharArray): Long {
        if (syncKeyChars.isEmpty()) return 0L
        val vaultId = SyncKeyStore.deriveVaultId(syncKeyChars, SyncNamespace.AUTHENTICATOR.wireValue)
        return rollbackStore.getState(SyncNamespace.AUTHENTICATOR, vaultId).highWaterSeq
    }
}
