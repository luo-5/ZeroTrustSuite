package net.zerotrust.notes

import android.content.Context
import net.zerotrust.crypto.SyncKeyStore

/**
 * 安全记事本固定备份与云同步密钥安全管理器（委托至 :core-crypto SyncKeyStore）
 * 1. V2 别名自动升级为 `ZT_Notes_SyncKey_Hardware_v2`（启用 `unlockedDeviceRequired = true` + `purposeAad = "notes_sync_key_v2"`）；
 * 2. 100% 向下只读兼容历史 V1 Keystore 别名 `ZT_Notes_SyncKey_Hardware` 与旧版存储键名；
 * 3. 新装首次初始化自动生成 CSPRNG 120-bit 高熵随机密钥。
 */
class NotesBackupKeyManager(context: Context) {

    companion object {
        internal const val PREFS_NAME = "zt_notes_sync_key_store"
        const val LEGACY_KEYSTORE_ALIAS = "ZT_Notes_SyncKey_Hardware"
        const val V2_KEYSTORE_ALIAS = "ZT_Notes_SyncKey_Hardware_v2"
        const val PURPOSE_AAD = "notes_sync_key_v2"
    }

    val syncKeyStore: SyncKeyStore = SyncKeyStore(
        context = context,
        prefsName = PREFS_NAME,
        keyAlias = LEGACY_KEYSTORE_ALIAS,
        purposeAad = PURPOSE_AAD.toByteArray(Charsets.UTF_8)
    )

    fun getFixedKey(): String = syncKeyStore.getOrCreateKey()

    fun getFixedKeyChars(): CharArray = syncKeyStore.getOrCreateKeyChars()

    fun saveFixedKey(newKey: String): Boolean = syncKeyStore.saveKey(newKey)

    fun saveFixedKey(newKeyChars: CharArray): Boolean = syncKeyStore.saveKey(newKeyChars)

    fun saveCustomKey(newKeyChars: CharArray): Result<Unit> = syncKeyStore.saveCustomKey(newKeyChars)

    fun rotateRandomKey(): String = syncKeyStore.rotateRandomKey()
}
