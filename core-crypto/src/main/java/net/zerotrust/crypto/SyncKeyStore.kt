package net.zerotrust.crypto

import android.content.Context
import android.security.keystore.UserNotAuthenticatedException
import java.util.Arrays

/**
 * 同步密钥读取或硬件解密失败异常（保留原密文绝不自动覆盖，区分锁屏不可用与密钥损坏/篡改）。
 */
class SyncKeyUnavailableException(
    message: String,
    val isDeviceLocked: Boolean = false,
    cause: Throwable? = null
) : SecurityException(message, cause)

/**
 * 统一的跨模块零信任同步/备份密钥硬件保险箱
 * 1. 100% 兼容原有 SharedPreferences 名称、键名与 Keystore 别名，老用户升级无缝读取并自动平滑迁移至 V2 硬件帧。
 * 2. 若已存在密文但硬件解密异常（如锁屏 UserNotAuthenticatedException / AEADBadTagException / TEE 错误），
 *    严格 fail-closed 抛出 SyncKeyUnavailableException，绝不静默生成新密钥覆盖原数据。
 * 3. 全新安装默认通过 CSPRNG 直接在 CharArray 上生成 120-bit 真随机同步密钥，避免中间 String 滞留堆内存。
 * 4. 迁移至 V2 后持久化 migrated_to_v2 标记，阻断后续降级回退至 V1 硬件帧。
 */
class SyncKeyStore internal constructor(
    private val backing: Backing,
    private val encryptedPrefKey: String,
    private val legacyPlainPrefKey: String,
    private val purposeAad: ByteArray
) {
    internal interface Backing {
        fun getString(key: String): String?
        fun getBoolean(key: String, defaultValue: Boolean): Boolean
        fun contains(key: String): Boolean
        fun saveEncryptedV2(encryptedPrefKey: String, encBase64: String, legacyPlainPrefKey: String, migratedFlagKey: String): Boolean
        fun markMigratedAndRemoveLegacy(legacyPlainPrefKey: String, migratedFlagKey: String)
        fun decryptMigrating(base64Text: String, purposeAad: ByteArray, allowLegacyV1Fallback: Boolean): Pair<ByteArray, Boolean>
        fun encryptV2(plainBytes: ByteArray, purposeAad: ByteArray): String
        fun getKeySecurityLevel(): HardwareKeyStoreManager.SecurityLevel
    }

    private class AndroidBacking(
        context: Context,
        prefsName: String,
        keyAlias: String
    ) : Backing {
        private val appContext = context.applicationContext
        private val prefs by lazy { appContext.getSharedPreferences(prefsName, Context.MODE_PRIVATE) }
        private val legacyKeyStoreManager by lazy { HardwareKeyStoreManager(keyAlias) }
        private val v2KeyStoreManager by lazy {
            HardwareKeyStoreManager("${keyAlias}_v2", unlockedDeviceRequired = true)
        }

        override fun getString(key: String): String? = prefs.getString(key, null)

        override fun getBoolean(key: String, defaultValue: Boolean): Boolean = prefs.getBoolean(key, defaultValue)

        override fun contains(key: String): Boolean = prefs.contains(key)

        override fun saveEncryptedV2(
            encryptedPrefKey: String,
            encBase64: String,
            legacyPlainPrefKey: String,
            migratedFlagKey: String
        ): Boolean {
            return prefs.edit()
                .putString(encryptedPrefKey, encBase64)
                .putBoolean(migratedFlagKey, true)
                .remove(legacyPlainPrefKey)
                .commit()
        }

        override fun markMigratedAndRemoveLegacy(legacyPlainPrefKey: String, migratedFlagKey: String) {
            prefs.edit()
                .putBoolean(migratedFlagKey, true)
                .remove(legacyPlainPrefKey)
                .commit()
        }

        override fun decryptMigrating(
            base64Text: String,
            purposeAad: ByteArray,
            allowLegacyV1Fallback: Boolean
        ): Pair<ByteArray, Boolean> = KeystoreBlobStore.decryptFromBase64Migrating(
            v2Manager = v2KeyStoreManager,
            legacyV1Manager = legacyKeyStoreManager,
            base64Text = base64Text,
            purposeAad = purposeAad,
            allowLegacyV1Fallback = allowLegacyV1Fallback
        )

        override fun encryptV2(plainBytes: ByteArray, purposeAad: ByteArray): String =
            KeystoreBlobStore.encryptToBase64V2(v2KeyStoreManager, plainBytes, purposeAad)

        override fun getKeySecurityLevel(): HardwareKeyStoreManager.SecurityLevel {
            return if (v2KeyStoreManager.hasKey()) {
                v2KeyStoreManager.getKeySecurityLevel()
            } else {
                legacyKeyStoreManager.getKeySecurityLevel()
            }
        }
    }

    constructor(
        context: Context,
        prefsName: String,
        keyAlias: String,
        encryptedPrefKey: String = "enc_fixed_sync_key",
        legacyPlainPrefKey: String = "plain_sync_key",
        purposeAad: ByteArray = "ZT_SYNC_KEY_V2:$prefsName:$keyAlias".toByteArray(Charsets.UTF_8)
    ) : this(
        backing = AndroidBacking(context, prefsName, keyAlias),
        encryptedPrefKey = encryptedPrefKey,
        legacyPlainPrefKey = legacyPlainPrefKey,
        purposeAad = purposeAad
    )

    enum class KeyStrength(val label: String, val scorePercent: Int) {
        WEAK("极弱", 20),
        MODERATE("中等", 55),
        STRONG("高强度", 85),
        CRYPTO_GRADE("密码级高熵", 100)
    }

    private val migratedToV2PrefKey: String = "${encryptedPrefKey}_migrated_to_v2"

    fun getKeySecurityLevel(): HardwareKeyStoreManager.SecurityLevel = backing.getKeySecurityLevel()

    /**
     * 获取当前生效的同步密钥（可抹零 CharArray）；
     * - 仅当 encryptedPrefKey 与 legacyPlainPrefKey 均不存在时才生成随机新密钥；
     * - 若 encryptedPrefKey 非空但解密失败（如锁屏、认证标签损坏、TEE 故障），严禁吞异常覆盖，直接抛出 SyncKeyUnavailableException。
     */
    fun getOrCreateKeyChars(): CharArray = synchronized(keyLock) {
        val encData = backing.getString(encryptedPrefKey)
        if (!encData.isNullOrBlank()) {
            val alreadyMigratedToV2 = backing.getBoolean(migratedToV2PrefKey, false)
            var plainBytes: ByteArray? = null
            try {
                val (decryptedBytes, wasMigratedFromV1) = backing.decryptMigrating(
                    base64Text = encData,
                    purposeAad = purposeAad,
                    allowLegacyV1Fallback = !alreadyMigratedToV2
                )
                plainBytes = decryptedBytes
                val decodedChars = CharUtils.utf8BytesToChars(plainBytes)
                val trimmed = CharUtils.trimChars(decodedChars)
                Arrays.fill(decodedChars, '\u0000')
                if (trimmed.isEmpty()) {
                    Arrays.fill(trimmed, '\u0000')
                    throw SyncKeyUnavailableException(
                        "同步密钥密文解码结果为空，已拒绝自动覆盖以保护现有金库数据"
                    )
                }
                if (wasMigratedFromV1) {
                    try {
                        val reEncryptedV2 = backing.encryptV2(plainBytes, purposeAad)
                        backing.saveEncryptedV2(
                            encryptedPrefKey,
                            reEncryptedV2,
                            legacyPlainPrefKey,
                            migratedToV2PrefKey
                        )
                    } catch (_: Exception) {
                        // V2 重加密失败时保留原有 V1 密文不中断当前读取
                    }
                } else if (!alreadyMigratedToV2 || backing.contains(legacyPlainPrefKey)) {
                    backing.markMigratedAndRemoveLegacy(legacyPlainPrefKey, migratedToV2PrefKey)
                }
                return trimmed
            } catch (e: SyncKeyUnavailableException) {
                throw e
            } catch (e: Throwable) {
                val locked = isUserNotAuthenticated(e)
                val msg = if (locked) {
                    "设备处于锁定状态，硬件密钥暂时不可用，请解锁屏幕后重试"
                } else {
                    "同步密钥硬件解密失败，已保留原密文拒绝覆盖 (${e.javaClass.simpleName})"
                }
                throw SyncKeyUnavailableException(msg, isDeviceLocked = locked, cause = e)
            } finally {
                if (plainBytes != null) Arrays.fill(plainBytes, 0.toByte())
            }
        }

        val legacyPlain = backing.getString(legacyPlainPrefKey)
        if (!legacyPlain.isNullOrBlank()) {
            val legacyChars = legacyPlain.toCharArray()
            if (saveKey(legacyChars)) {
                backing.markMigratedAndRemoveLegacy(legacyPlainPrefKey, migratedToV2PrefKey)
            }
            return legacyChars
        }

        return rotateRandomKeyChars()
    }

    fun getOrCreateKey(): String {
        val chars = getOrCreateKeyChars()
        return try {
            String(chars)
        } finally {
            Arrays.fill(chars, '\u0000')
        }
    }

    fun saveCustomKey(newKeyChars: CharArray): Result<Unit> {
        val cleanChars = CharUtils.trimChars(newKeyChars)
        return try {
            if (cleanChars.size < MIN_CUSTOM_KEY_LENGTH) {
                return Result.failure(
                    IllegalArgumentException("自定义同步密钥至少需要 $MIN_CUSTOM_KEY_LENGTH 位字符")
                )
            }
            val strength = assessKeyEntropy(cleanChars)
            if (strength.ordinal < KeyStrength.MODERATE.ordinal) {
                return Result.failure(
                    IllegalArgumentException("同步密钥强度过弱（${strength.label}），请混用大小写字母、数字或符号并避免重复字符")
                )
            }
            if (saveKey(cleanChars)) {
                Result.success(Unit)
            } else {
                Result.failure(IllegalStateException("同步密钥硬件加密保存失败"))
            }
        } finally {
            Arrays.fill(cleanChars, '\u0000')
        }
    }

    fun saveKey(newKeyChars: CharArray): Boolean = synchronized(keyLock) {
        val cleanChars = CharUtils.trimChars(newKeyChars)
        if (cleanChars.size < MIN_KEY_LENGTH) {
            Arrays.fill(cleanChars, '\u0000')
            return false
        }

        val plainBytes = CharUtils.charsToUtf8Bytes(cleanChars)
        return try {
            val encBase64 = backing.encryptV2(plainBytes, purposeAad)
            backing.saveEncryptedV2(encryptedPrefKey, encBase64, legacyPlainPrefKey, migratedToV2PrefKey)
        } catch (_: Exception) {
            false
        } finally {
            Arrays.fill(cleanChars, '\u0000')
            Arrays.fill(plainBytes, 0.toByte())
        }
    }

    fun saveKey(newKey: String): Boolean {
        val chars = newKey.toCharArray()
        return try {
            saveKey(chars)
        } finally {
            Arrays.fill(chars, '\u0000')
        }
    }

    fun rotateRandomKeyChars(): CharArray {
        val fresh = generateRandomSyncKeyChars()
        var saved = false
        try {
            saved = saveKey(fresh)
            if (!saved) throw SyncKeyUnavailableException("无法保存同步密钥，请检查设备锁定状态与存储空间")
            return fresh
        } finally {
            if (!saved) fresh.fill('\u0000')
        }
    }

    fun rotateRandomKey(): String {
        val fresh = rotateRandomKeyChars()
        return try {
            String(fresh)
        } finally {
            Arrays.fill(fresh, '\u0000')
        }
    }

    private fun isUserNotAuthenticated(error: Throwable): Boolean {
        var cur: Throwable? = error
        while (cur != null) {
            if (cur is UserNotAuthenticatedException ||
                cur.javaClass.name == "android.security.keystore.UserNotAuthenticatedException" ||
                cur.javaClass.simpleName == "UserNotAuthenticatedException"
            ) {
                return true
            }
            cur = cur.cause
        }
        return false
    }

    companion object {
        // Different screens may open independent stores backed by the same preferences.
        private val keyLock = Any()

        const val MIN_KEY_LENGTH = 6
        const val MIN_CUSTOM_KEY_LENGTH = 12

        fun assessKeyEntropy(chars: CharArray): KeyStrength =
            SyncKeyCryptoOps.assessKeyEntropy(chars)

        /**
         * 直接在 CharArray 上生成形如 ZT-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX 的 120-bit 真随机同步密钥，
         * 全程不分配中间 String 对象，方便调用方在使用完毕后彻底物理抹零。
         */
        fun generateRandomSyncKeyChars(): CharArray =
            SyncKeyCryptoOps.generateRandomSyncKeyChars()

        fun generateRandomSyncKey(): String {
            val chars = generateRandomSyncKeyChars()
            return try {
                String(chars)
            } finally {
                Arrays.fill(chars, '\u0000')
            }
        }

        fun deriveVaultId(syncKey: CharArray, namespace: String): String =
            SyncKeyCryptoOps.hmacSha256Hex(syncKey, "ZT-BlindRelay-VaultId-v1:$namespace")

        fun deriveAuthToken(syncKey: CharArray, namespace: String): String =
            SyncKeyCryptoOps.hmacSha256Hex(syncKey, "ZT-BlindRelay-AuthToken-v1:$namespace")
    }
}
