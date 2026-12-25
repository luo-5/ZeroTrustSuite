package net.zerotrust.notes

import android.content.Context
import android.content.SharedPreferences
import net.zerotrust.crypto.AeadCipher
import net.zerotrust.crypto.Argon2Kdf
import net.zerotrust.crypto.BiometricCryptoHelper
import net.zerotrust.crypto.CharUtils
import net.zerotrust.crypto.LockTimeoutOption
import net.zerotrust.crypto.MonotonicAutoLockController
import net.zerotrust.crypto.PinAttemptLimiter
import net.zerotrust.crypto.PinHasher
import net.zerotrust.ui.theme.ZeroTrustThemeMode
import java.security.MessageDigest
import java.util.Arrays
import java.util.Base64

/**
 * 安全记事本偏好配置、Argon2id V3 PIN、尝试限流器、强生物识别封装及删除墓碑代理层
 */
class NotesPreferences internal constructor(
    prefsProvider: () -> SharedPreferences,
    private val secretEncryptor: ((ByteArray, ByteArray) -> ByteArray)? = null,
    private val secretDecryptor: ((ByteArray, ByteArray) -> ByteArray)? = null,
    customLimiter: PinAttemptLimiter? = null
) {
    constructor(
        context: Context,
        secretEncryptor: ((ByteArray, ByteArray) -> ByteArray)? = null,
        secretDecryptor: ((ByteArray, ByteArray) -> ByteArray)? = null
    ) : this(
        prefsProvider = {
            context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        },
        secretEncryptor = secretEncryptor,
        secretDecryptor = secretDecryptor
    )

    internal constructor(sharedPreferences: SharedPreferences) : this(
        prefsProvider = { sharedPreferences }
    )

    private val prefs: SharedPreferences by lazy(prefsProvider)
    private val tombstones: NotesTombstoneStore by lazy { NotesTombstoneStore(prefs) }
    val pinAttemptLimiter: PinAttemptLimiter by lazy {
        customLimiter ?: PinAttemptLimiter(prefs = prefs, keyPrefix = "zt_notes_pin_limiter_")
    }

    companion object {
        const val PREFS_NAME = "zt_notes_tombstones"
        private const val KEY_THEME_MODE = "keep_theme_mode"
        private const val KEY_GRID_VIEW = "keep_grid_view"
        private const val KEY_STARTUP_LOCK = "keep_startup_lock"
        private const val KEY_LOCK_TIMEOUT_MS = "keep_lock_timeout_ms"
        private const val KEY_PRIVACY_PIN_HASH = "keep_privacy_pin_hash"
        private const val KEY_CUSTOM_LABELS = "keep_custom_labels"
        private const val KEY_STRONG_BIO_ENABLED = "strong_biometric_enabled"
        private const val KEY_STRONG_BIO_WRAPPED_DEK = "strong_bio_wrapped_dek"
        private const val KEY_STRONG_BIO_PIN_SALT = "strong_bio_pin_salt"
        private const val KEY_STRONG_BIO_PIN_CIPHER = "strong_bio_pin_cipher"
        private const val KEY_LAST_CLOUD_SYNC_MS = "last_cloud_sync_ms"
        private const val KEY_ENC_RELAY_ADMISSION = "enc_relay_admission_key"

        val STRONG_BIO_SECRET_AAD = "notes_strong_bio_dek_v2".toByteArray(Charsets.UTF_8)
        private val STRONG_BIO_PIN_BACKUP_AAD = "notes_strong_bio_pin_backup_v2".toByteArray(Charsets.UTF_8)
        private val RELAY_ADMISSION_AAD = "notes_relay_admission_v2".toByteArray(Charsets.UTF_8)

        const val MIN_PIN_LENGTH = 4
        const val DEFAULT_TOMBSTONE_TTL_MS = 180L * 24L * 60L * 60L * 1000L
        const val MAX_TOMBSTONE_COUNT = 2000
    }

    fun getThemeMode(): ZeroTrustThemeMode {
        val raw = prefs.getString(KEY_THEME_MODE, ZeroTrustThemeMode.LIGHT.id)
        return ZeroTrustThemeMode.fromId(raw, defaultMode = ZeroTrustThemeMode.LIGHT)
    }

    fun setThemeMode(mode: ZeroTrustThemeMode) {
        prefs.edit().putString(KEY_THEME_MODE, mode.id).apply()
    }

    fun isGridView(): Boolean = prefs.getBoolean(KEY_GRID_VIEW, true)

    fun setGridView(isGrid: Boolean) {
        prefs.edit().putBoolean(KEY_GRID_VIEW, isGrid).apply()
    }

    fun isAppStartupLockEnabled(): Boolean = prefs.getBoolean(KEY_STARTUP_LOCK, false)

    fun setAppStartupLockEnabled(enabled: Boolean) {
        val effective = if (isStrongBiometricEnabled()) true else enabled
        prefs.edit().putBoolean(KEY_STARTUP_LOCK, effective).apply()
    }

    fun shouldStartLocked(context: Context): Boolean {
        if (isStrongBiometricEnabled()) return true
        if (!isAppStartupLockEnabled()) return false
        return hasCustomPrivacyPin() ||
            BiometricCryptoHelper.isBiometricAvailable(context)
    }

    fun getLockTimeoutOption(): LockTimeoutOption =
        LockTimeoutOption.fromTimeoutMs(prefs.getLong(KEY_LOCK_TIMEOUT_MS, LockTimeoutOption.MINUTE_1.timeoutMs))

    fun setLockTimeoutOption(option: LockTimeoutOption) {
        prefs.edit().putLong(KEY_LOCK_TIMEOUT_MS, option.timeoutMs).apply()
    }

    fun createAutoLockController(): MonotonicAutoLockController =
        MonotonicAutoLockController(initialTimeout = getLockTimeoutOption())

    fun hasCustomPrivacyPin(): Boolean {
        return !prefs.getString(KEY_PRIVACY_PIN_HASH, null).isNullOrBlank()
    }

    fun setPrivacyPin(pinChars: CharArray): Boolean {
        val cleanChars = CharUtils.trimChars(pinChars)
        if (cleanChars.size < MIN_PIN_LENGTH) {
            Arrays.fill(cleanChars, '\u0000')
            return false
        }
        return try {
            val v3Hash = PinHasher.hashPin(cleanChars)
            prefs.edit().putString(KEY_PRIVACY_PIN_HASH, v3Hash).apply()
            true
        } finally {
            Arrays.fill(cleanChars, '\u0000')
        }
    }

    fun setPrivacyPin(pin: String): Boolean {
        val chars = pin.toCharArray()
        return try {
            setPrivacyPin(chars)
        } finally {
            Arrays.fill(chars, '\u0000')
        }
    }

    fun verifyPrivacyPin(pinChars: CharArray): Boolean {
        val stored = prefs.getString(KEY_PRIVACY_PIN_HASH, null)
        if (stored.isNullOrBlank()) return false
        val cleanChars = CharUtils.trimChars(pinChars)
        if (cleanChars.size < MIN_PIN_LENGTH) {
            Arrays.fill(cleanChars, '\u0000')
            return false
        }

        return try {
            if (PinHasher.isModernHash(stored)) {
                PinHasher.verifyPin(cleanChars, stored)
            } else {
                val cleanBytes = CharUtils.charsToUtf8Bytes(cleanChars)
                try {
                    val expectedBytes = stored.lowercase().toByteArray(Charsets.UTF_8)
                    val prefixBytes = "ZT_PIN_SALT_V1:".toByteArray(Charsets.UTF_8)
                    val digest = MessageDigest.getInstance("SHA-256").apply {
                        update(prefixBytes)
                        update(cleanBytes)
                    }.digest()
                    val actualBytes = digest.joinToString("") { "%02x".format(it) }.toByteArray(Charsets.UTF_8)
                    val matched = MessageDigest.isEqual(expectedBytes, actualBytes)
                    if (matched) setPrivacyPin(cleanChars)
                    matched
                } finally {
                    Arrays.fill(cleanBytes, 0.toByte())
                }
            }
        } finally {
            Arrays.fill(cleanChars, '\u0000')
        }
    }

    fun verifyPrivacyPin(pin: String): Boolean {
        val chars = pin.toCharArray()
        return try {
            verifyPrivacyPin(chars)
        } finally {
            Arrays.fill(chars, '\u0000')
        }
    }

    fun verifyPrivacyPinWithLimiter(pinChars: CharArray): Boolean {
        val status = pinAttemptLimiter.getStatus()
        if (status.isLockedOut) return false
        val matched = verifyPrivacyPin(pinChars)
        if (matched) pinAttemptLimiter.recordSuccess() else pinAttemptLimiter.recordFailure()
        return matched
    }

    fun clearPrivacyPin(): Boolean {
        prefs.edit().remove(KEY_PRIVACY_PIN_HASH).apply()
        clearStrongBioPinBackup()
        return true
    }

    fun isStrongBiometricEnabled(): Boolean =
        prefs.getBoolean(KEY_STRONG_BIO_ENABLED, false) && getStrongBioWrappedDek() != null

    fun setStrongBiometricEnabled(enabled: Boolean, wrappedFrame: ByteArray?) {
        if (enabled && wrappedFrame != null && wrappedFrame.isNotEmpty()) {
            prefs.edit()
                .putBoolean(KEY_STRONG_BIO_ENABLED, true)
                .putString(KEY_STRONG_BIO_WRAPPED_DEK, Base64.getEncoder().encodeToString(wrappedFrame))
                .apply()
        } else {
            prefs.edit()
                .putBoolean(KEY_STRONG_BIO_ENABLED, false)
                .remove(KEY_STRONG_BIO_WRAPPED_DEK)
                .apply()
            clearStrongBioPinBackup()
        }
    }

    fun getStrongBioWrappedDek(): ByteArray? {
        val encoded = prefs.getString(KEY_STRONG_BIO_WRAPPED_DEK, null) ?: return null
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
            prefs.edit()
                .putString(KEY_STRONG_BIO_PIN_SALT, Base64.getEncoder().encodeToString(salt))
                .putString(KEY_STRONG_BIO_PIN_CIPHER, Base64.getEncoder().encodeToString(cipher))
                .apply()
        } finally {
            Arrays.fill(clean, '\u0000')
            kek.close()
        }
    }

    fun tryUnwrapStrongDekWithPin(pinChars: CharArray): ByteArray? {
        val saltB64 = prefs.getString(KEY_STRONG_BIO_PIN_SALT, null) ?: return null
        val cipherB64 = prefs.getString(KEY_STRONG_BIO_PIN_CIPHER, null) ?: return null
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
        prefs.edit()
            .remove(KEY_STRONG_BIO_PIN_SALT)
            .remove(KEY_STRONG_BIO_PIN_CIPHER)
            .apply()
    }

    fun getLastCloudSyncMs(): Long = prefs.getLong(KEY_LAST_CLOUD_SYNC_MS, 0L)

    fun setLastCloudSyncMs(timestampMs: Long) {
        prefs.edit().putLong(KEY_LAST_CLOUD_SYNC_MS, timestampMs).apply()
    }

    fun hasRelayAdmissionKey(): Boolean =
        !prefs.getString(KEY_ENC_RELAY_ADMISSION, null).isNullOrBlank()

    fun saveRelayAdmissionKey(keyChars: CharArray?) {
        if (keyChars == null || keyChars.isEmpty()) {
            prefs.edit().remove(KEY_ENC_RELAY_ADMISSION).apply()
            return
        }
        val encryptor = secretEncryptor ?: return
        val clean = CharUtils.trimChars(keyChars)
        if (clean.isEmpty()) {
            prefs.edit().remove(KEY_ENC_RELAY_ADMISSION).apply()
            return
        }
        val plain = CharUtils.charsToUtf8Bytes(clean)
        try {
            val cipher = encryptor(plain, RELAY_ADMISSION_AAD)
            prefs.edit().putString(KEY_ENC_RELAY_ADMISSION, Base64.getEncoder().encodeToString(cipher)).apply()
        } finally {
            Arrays.fill(clean, '\u0000')
            Arrays.fill(plain, 0.toByte())
        }
    }

    fun getRelayAdmissionKeyChars(): CharArray? {
        val encoded = prefs.getString(KEY_ENC_RELAY_ADMISSION, null) ?: return null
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

    fun getCustomLabels(): List<String> {
        val defaultLabels = listOf("服务器", "2FA恢复码", "助记词", "待办", "灵感")
        val saved = prefs.getStringSet(KEY_CUSTOM_LABELS, null) ?: return defaultLabels
        return (defaultLabels + saved).distinct()
    }

    fun addCustomLabel(label: String): List<String> {
        val clean = label.replace("#", "").trim()
        if (clean.isEmpty()) return getCustomLabels()
        val next = (prefs.getStringSet(KEY_CUSTOM_LABELS, emptySet()) ?: emptySet()).toMutableSet()
        next.add(clean)
        prefs.edit().putStringSet(KEY_CUSTOM_LABELS, next).apply()
        return getCustomLabels()
    }

    fun pruneExpiredDeletedIds(
        nowMs: Long = System.currentTimeMillis(),
        ttlMs: Long = DEFAULT_TOMBSTONE_TTL_MS,
        maxEntries: Int = MAX_TOMBSTONE_COUNT
    ): Int = tombstones.pruneExpiredDeletedIds(nowMs, ttlMs, maxEntries)

    fun getDeletedNoteIds(nowMs: Long = System.currentTimeMillis()): Set<String> =
        tombstones.getDeletedNoteIds(nowMs)

    fun recordDeletedNoteId(id: String, deletedAtMs: Long = System.currentTimeMillis()) =
        tombstones.recordDeletedNoteId(id, deletedAtMs)

    fun mergeDeletedNoteIds(ids: Collection<String>, recordedAtMs: Long = System.currentTimeMillis()) =
        tombstones.mergeDeletedNoteIds(ids, recordedAtMs)

    fun removeDeletedNoteIds(ids: Collection<String>) =
        tombstones.removeDeletedNoteIds(ids)

    fun savePreSyncDeletedIdsSnapshot(ids: Set<String>) =
        tombstones.savePreSyncDeletedIdsSnapshot(ids)

    fun restorePreSyncDeletedIdsSnapshot(): Boolean =
        tombstones.restorePreSyncDeletedIdsSnapshot()

    fun getSyncBaselineHashes(): Map<String, String> =
        tombstones.getSyncBaselineHashes()

    fun saveSyncBaselineHashes(notes: List<SecureNote>) =
        tombstones.saveSyncBaselineHashes(notes)
}
