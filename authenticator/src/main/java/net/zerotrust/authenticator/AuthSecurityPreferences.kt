package net.zerotrust.authenticator

import android.content.Context
import net.zerotrust.crypto.AeadCipher
import net.zerotrust.crypto.Argon2Kdf
import net.zerotrust.crypto.BiometricCryptoHelper
import net.zerotrust.crypto.CharUtils
import net.zerotrust.crypto.LockTimeoutOption
import net.zerotrust.crypto.MonotonicAutoLockController
import net.zerotrust.crypto.PinAttemptLimiter
import net.zerotrust.crypto.PinHasher
import net.zerotrust.ui.theme.ZeroTrustThemeMode
import java.util.Arrays
import java.util.Base64

/**
 * 身份验证器安全策略、PIN 哈希、强生物识别封装元数据、主题与不可逆删除墓碑持久化层。
 */
class AuthSecurityPreferences(
    private val securityBackend: KeyValueBackend,
    private val metaBackend: KeyValueBackend,
    private val secretEncryptor: ((ByteArray, ByteArray) -> ByteArray)? = null,
    private val secretDecryptor: ((ByteArray, ByteArray) -> ByteArray)? = null,
    val pinAttemptLimiter: PinAttemptLimiter? = null
) {
    fun isStartupLockEnabled(): Boolean = securityBackend.getBoolean(KEY_STARTUP_LOCK, false)

    fun setStartupLockEnabled(enabled: Boolean) {
        if (!enabled && isStrongBiometricEnabled()) {
            return
        }
        securityBackend.putBoolean(KEY_STARTUP_LOCK, enabled)
    }

    fun shouldStartLocked(context: Context): Boolean {
        if (isStrongBiometricEnabled()) return true
        if (!isStartupLockEnabled()) return false
        return hasPinConfigured() || BiometricCryptoHelper.isBiometricAvailable(context)
    }

    fun isPrivacyMaskEnabled(): Boolean = securityBackend.getBoolean(KEY_PRIVACY_MASK, false)

    fun setPrivacyMaskEnabled(enabled: Boolean) {
        securityBackend.putBoolean(KEY_PRIVACY_MASK, enabled)
    }

    fun getThemeMode(): ZeroTrustThemeMode =
        ZeroTrustThemeMode.fromId(securityBackend.getString(KEY_THEME_MODE, null), ZeroTrustThemeMode.SYSTEM)

    fun setThemeMode(mode: ZeroTrustThemeMode) {
        securityBackend.putString(KEY_THEME_MODE, mode.id)
    }

    fun getLockTimeoutOption(): LockTimeoutOption =
        LockTimeoutOption.fromTimeoutMs(securityBackend.getLong(KEY_LOCK_TIMEOUT_MS, LockTimeoutOption.MINUTE_1.timeoutMs))

    fun setLockTimeoutOption(option: LockTimeoutOption) {
        securityBackend.putLong(KEY_LOCK_TIMEOUT_MS, option.timeoutMs)
    }

    fun createAutoLockController(): MonotonicAutoLockController =
        MonotonicAutoLockController(initialTimeout = getLockTimeoutOption())

    fun hasPinConfigured(): Boolean = PinHasher.isModernHash(securityBackend.getString(KEY_PIN_HASH, null))

    fun savePin(pinChars: CharArray): Boolean {
        val clean = CharUtils.trimChars(pinChars)
        return try {
            if (clean.size < MIN_PIN_LENGTH) return false
            securityBackend.putString(KEY_PIN_HASH, PinHasher.hashPin(clean))
            true
        } finally {
            Arrays.fill(clean, '\u0000')
        }
    }

    fun verifyPin(pinChars: CharArray): Boolean {
        val stored = securityBackend.getString(KEY_PIN_HASH, null) ?: return false
        val clean = CharUtils.trimChars(pinChars)
        return try {
            if (clean.isEmpty()) false else PinHasher.verifyPin(clean, stored)
        } finally {
            Arrays.fill(clean, '\u0000')
        }
    }

    fun verifyPinWithLimiter(pinChars: CharArray): Boolean {
        val limiter = pinAttemptLimiter
        if (limiter != null && limiter.getStatus().isLockedOut) {
            return false
        }
        val ok = verifyPin(pinChars)
        if (limiter != null) {
            if (ok) limiter.recordSuccess() else limiter.recordFailure()
        }
        return ok
    }

    fun verifyPinHashForRecovery(pinChars: CharArray): Boolean = verifyPinWithLimiter(pinChars)

    fun hasStrongBioPinBackup(): Boolean =
        !securityBackend.getString(KEY_STRONG_BIO_PIN_SALT, null).isNullOrBlank() &&
            !securityBackend.getString(KEY_STRONG_BIO_PIN_CIPHER, null).isNullOrBlank()

    fun wrapStrongDekWithPin(rawDek: ByteArray, pinChars: CharArray) {
        saveStrongBioPinBackup(rawDek, pinChars)
    }

    fun clearPin() {
        securityBackend.remove(KEY_PIN_HASH)
        clearStrongBioPinBackup()
    }

    fun isStrongBiometricEnabled(): Boolean =
        securityBackend.getBoolean(KEY_STRONG_BIO_ENABLED, false) && getStrongBioWrappedDek() != null

    fun setStrongBiometricEnabled(enabled: Boolean, wrappedFrame: ByteArray?) {
        if (enabled && wrappedFrame != null && wrappedFrame.isNotEmpty()) {
            securityBackend.putBoolean(KEY_STRONG_BIO_ENABLED, true)
            securityBackend.putString(KEY_STRONG_BIO_WRAPPED_DEK, Base64.getEncoder().encodeToString(wrappedFrame))
        } else {
            securityBackend.putBoolean(KEY_STRONG_BIO_ENABLED, false)
            securityBackend.remove(KEY_STRONG_BIO_WRAPPED_DEK)
            clearStrongBioPinBackup()
        }
    }

    fun getStrongBioWrappedDek(): ByteArray? {
        val encoded = securityBackend.getString(KEY_STRONG_BIO_WRAPPED_DEK, null) ?: return null
        return try {
            Base64.getDecoder().decode(encoded)
        } catch (_: Exception) {
            null
        }
    }

    fun saveStrongBioPinBackup(rawDek: ByteArray, pinChars: CharArray) {
        val clean = CharUtils.trimChars(pinChars)
        if (clean.size < MIN_PIN_LENGTH) {
            Arrays.fill(clean, '\u0000')
            return
        }
        val salt = Argon2Kdf.generateSalt(16)
        val kek = Argon2Kdf.deriveKey(clean, salt, iterations = 2, memoryKb = 16384, parallelism = 2)
        try {
            val cipher = AeadCipher.encryptV2(rawDek, kek, STRONG_BIO_PIN_BACKUP_AAD)
            securityBackend.putString(KEY_STRONG_BIO_PIN_SALT, Base64.getEncoder().encodeToString(salt))
            securityBackend.putString(KEY_STRONG_BIO_PIN_CIPHER, Base64.getEncoder().encodeToString(cipher))
        } finally {
            Arrays.fill(clean, '\u0000')
            kek.close()
        }
    }

    fun tryUnwrapStrongDekWithPin(pinChars: CharArray): ByteArray? {
        val saltB64 = securityBackend.getString(KEY_STRONG_BIO_PIN_SALT, null) ?: return null
        val cipherB64 = securityBackend.getString(KEY_STRONG_BIO_PIN_CIPHER, null) ?: return null
        val clean = CharUtils.trimChars(pinChars)
        return try {
            val salt = Base64.getDecoder().decode(saltB64)
            val cipher = Base64.getDecoder().decode(cipherB64)
            val kek = Argon2Kdf.deriveKey(clean, salt, iterations = 2, memoryKb = 16384, parallelism = 2)
            try {
                AeadCipher.decrypt(cipher, kek, STRONG_BIO_PIN_BACKUP_AAD)
            } finally {
                kek.close()
            }
        } catch (_: Exception) {
            null
        } finally {
            Arrays.fill(clean, '\u0000')
        }
    }

    fun clearStrongBioPinBackup() {
        securityBackend.remove(KEY_STRONG_BIO_PIN_SALT)
        securityBackend.remove(KEY_STRONG_BIO_PIN_CIPHER)
    }

    fun getLastCloudSyncMs(): Long = securityBackend.getLong(KEY_LAST_CLOUD_SYNC_MS, 0L)

    fun setLastCloudSyncMs(timestampMs: Long) {
        securityBackend.putLong(KEY_LAST_CLOUD_SYNC_MS, timestampMs)
    }

    fun hasRelayAdmissionKey(): Boolean =
        !securityBackend.getString(KEY_ENC_RELAY_ADMISSION, null).isNullOrBlank()

    fun saveRelayAdmissionKey(keyChars: CharArray?) {
        if (keyChars == null || keyChars.isEmpty()) {
            securityBackend.remove(KEY_ENC_RELAY_ADMISSION)
            return
        }
        val encryptor = secretEncryptor ?: return
        val clean = CharUtils.trimChars(keyChars)
        if (clean.isEmpty()) {
            securityBackend.remove(KEY_ENC_RELAY_ADMISSION)
            return
        }
        val plain = CharUtils.charsToUtf8Bytes(clean)
        try {
            val cipher = encryptor(plain, RELAY_ADMISSION_AAD)
            securityBackend.putString(KEY_ENC_RELAY_ADMISSION, Base64.getEncoder().encodeToString(cipher))
        } finally {
            Arrays.fill(clean, '\u0000')
            Arrays.fill(plain, 0.toByte())
        }
    }

    fun getRelayAdmissionKeyChars(): CharArray? {
        val encoded = securityBackend.getString(KEY_ENC_RELAY_ADMISSION, null) ?: return null
        val decryptor = secretDecryptor ?: return null
        var plain: ByteArray? = null
        return try {
            val frame = Base64.getDecoder().decode(encoded)
            plain = decryptor(frame, RELAY_ADMISSION_AAD)
            CharUtils.utf8BytesToChars(plain)
        } catch (_: Exception) {
            null
        } finally {
            plain?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    fun getDeletedTombstones(): Set<String> {
        val rawSet = metaBackend.getStringSet(KEY_DELETED_TOMBSTONES, emptySet())
        if (rawSet.isEmpty()) return emptySet()
        if (rawSet.all { TotpAccount.isHashedTombstone(it) }) return rawSet
        val migrated = rawSet.mapNotNull { token ->
            TotpAccount.normalizeTombstoneToken(token).takeIf { it.isNotEmpty() }
        }.toSet()
        metaBackend.putStringSet(KEY_DELETED_TOMBSTONES, migrated)
        return migrated
    }

    fun setDeletedTombstones(tombstones: Set<String>) {
        val normalized = tombstones.mapNotNull { token ->
            TotpAccount.normalizeTombstoneToken(token).takeIf { it.isNotEmpty() }
        }.toSet()
        metaBackend.putStringSet(KEY_DELETED_TOMBSTONES, normalized)
    }

    fun mergeDeletedTombstones(remoteTombstones: Set<String>): Set<String> {
        if (remoteTombstones.isEmpty()) return getDeletedTombstones()
        val merged = getDeletedTombstones().toMutableSet()
        remoteTombstones.forEach { token ->
            val normalized = TotpAccount.normalizeTombstoneToken(token)
            if (normalized.isNotEmpty()) merged.add(normalized)
        }
        metaBackend.putStringSet(KEY_DELETED_TOMBSTONES, merged)
        return merged
    }

    fun recordDeletedAccount(account: TotpAccount) {
        val current = getDeletedTombstones().toMutableSet()
        current.add(account.tombstoneIdHash())
        current.add(account.tombstoneFingerprintHash())
        current.add(account.tombstoneLegacyFingerprintHash())
        metaBackend.putStringSet(KEY_DELETED_TOMBSTONES, current)
    }

    fun clearDeletedTombstone(account: TotpAccount) {
        val current = getDeletedTombstones().toMutableSet()
        val changed = current.remove(account.tombstoneIdHash()) or
            current.remove(account.tombstoneFingerprintHash()) or
            current.remove(account.tombstoneLegacyFingerprintHash()) or
            current.remove(account.id) or
            current.remove(account.normalizedFingerprint()) or
            current.remove(account.legacyNormalizedFingerprint())
        if (changed) {
            metaBackend.putStringSet(KEY_DELETED_TOMBSTONES, current)
        }
    }

    companion object {
        const val PREFS_SECURITY = "zt_auth_security_prefs"
        const val PREFS_META = "zt_auth_vault_meta"
        const val PREFS_PIN_LIMITER = "zt_auth_pin_limiter"
        const val MIN_PIN_LENGTH = 4

        private const val KEY_STARTUP_LOCK = "biometric_lock_enabled"
        private const val KEY_PRIVACY_MASK = "privacy_mask_enabled"
        private const val KEY_THEME_MODE = "theme_mode"
        private const val KEY_LOCK_TIMEOUT_MS = "lock_timeout_ms"
        private const val KEY_PIN_HASH = "pin_hash"
        private const val KEY_STRONG_BIO_ENABLED = "strong_biometric_enabled"
        private const val KEY_STRONG_BIO_WRAPPED_DEK = "strong_bio_wrapped_dek"
        private const val KEY_STRONG_BIO_PIN_SALT = "strong_bio_pin_salt"
        private const val KEY_STRONG_BIO_PIN_CIPHER = "strong_bio_pin_cipher"
        private const val KEY_LAST_CLOUD_SYNC_MS = "last_cloud_sync_ms"
        private const val KEY_ENC_RELAY_ADMISSION = "enc_relay_admission_key"
        private const val KEY_DELETED_TOMBSTONES = "deleted_account_tombstones"

        val STRONG_BIO_SECRET_AAD = "auth_strong_bio_dek_v2".toByteArray(Charsets.UTF_8)
        private val STRONG_BIO_PIN_BACKUP_AAD = "auth_strong_bio_pin_backup_v2".toByteArray(Charsets.UTF_8)
        private val RELAY_ADMISSION_AAD = "auth_relay_admission_v2".toByteArray(Charsets.UTF_8)

        fun create(
            context: Context,
            secretEncryptor: (ByteArray, ByteArray) -> ByteArray,
            secretDecryptor: (ByteArray, ByteArray) -> ByteArray
        ): AuthSecurityPreferences {
            val app = context.applicationContext
            val secPrefs = app.getSharedPreferences(PREFS_SECURITY, Context.MODE_PRIVATE)
            val metaPrefs = app.getSharedPreferences(PREFS_META, Context.MODE_PRIVATE)
            return AuthSecurityPreferences(
                securityBackend = SharedPreferencesBackend(secPrefs),
                metaBackend = SharedPreferencesBackend(metaPrefs),
                secretEncryptor = secretEncryptor,
                secretDecryptor = secretDecryptor,
                pinAttemptLimiter = PinAttemptLimiter(app, prefsName = PREFS_PIN_LIMITER)
            )
        }
    }
}
