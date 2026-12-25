package net.zerotrust.crypto

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import java.security.KeyStore
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/**
 * Android Keystore 硬件安全芯片管理器 (TEE / StrongBox Keymaster)
 * - 针对第三方固件 (LineageOS / AOSP) 提供 StrongBox -> TEE 多级安全降级回退机制；
 * - 支持 API 28+ `unlockedDeviceRequired` 锁屏保护及 3 级回退；
 * - 支持可选 GCM AAD（用于 KeystoreBlobStore V2 用途域隔离）；
 * - 精确探测密钥所处的硬件隔离等级 (STRONGBOX / TEE / SOFTWARE / UNKNOWN)。
 */
class HardwareKeyStoreManager(
    private val keyAlias: String = "ZeroTrustMasterKey",
    private val unlockedDeviceRequired: Boolean = false
) {
    enum class SecurityLevel {
        STRONGBOX,
        TEE,
        SOFTWARE,
        UNKNOWN
    }

    private val keyStore: KeyStore by lazy {
        KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
    }

    fun hasKey(): Boolean {
        return try {
            keyStore.containsAlias(keyAlias)
        } catch (_: Exception) {
            false
        }
    }

    fun getOrCreateHardwareKey(): SecretKey {
        synchronized(lockFor(keyAlias)) {
            if (keyStore.containsAlias(keyAlias)) {
                val entry = keyStore.getEntry(keyAlias, null) as? KeyStore.SecretKeyEntry
                if (entry != null) return entry.secretKey
            }
            return generateKeyWithFallback()
        }
    }

    /**
     * 查询当前别名是否处于已生效的 API 28+ unlockedDeviceRequired 保护状态（若 Tier 3 降级则返回 false）。
     */
    fun isUnlockedDeviceRequiredEnforced(): Boolean {
        val recorded = unlockedEnforcementByAlias[keyAlias]
        if (recorded != null) return recorded
        return unlockedDeviceRequired && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P && hasKey()
    }

    private fun generateKeyWithFallback(): SecretKey {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            if (unlockedDeviceRequired) {
                // Tier 1: StrongBox + unlockedDeviceRequired
                tryGenerateKey(useStrongBox = true, requireUnlocked = true)?.let {
                    unlockedEnforcementByAlias[keyAlias] = true
                    return it
                }
                // Tier 2: TEE + unlockedDeviceRequired
                tryGenerateKey(useStrongBox = false, requireUnlocked = true)?.let {
                    unlockedEnforcementByAlias[keyAlias] = true
                    return it
                }
                // Tier 3: Standard TEE fallback (unlockedDeviceRequired degraded to false)
                unlockedEnforcementByAlias[keyAlias] = false
                return generateStandardTeeKey()
            } else {
                unlockedEnforcementByAlias[keyAlias] = false
                // Tier 1: StrongBox
                tryGenerateKey(useStrongBox = true, requireUnlocked = false)?.let { return it }
                // Tier 2: Standard TEE
                return generateStandardTeeKey()
            }
        }

        // API 26..27: Standard TEE
        unlockedEnforcementByAlias[keyAlias] = false
        return generateStandardTeeKey()
    }

    private fun tryGenerateKey(useStrongBox: Boolean, requireUnlocked: Boolean): SecretKey? {
        return try {
            val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
            val builder = KeyGenParameterSpec.Builder(
                keyAlias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                builder.setIsStrongBoxBacked(useStrongBox)
                if (requireUnlocked) {
                    builder.setUnlockedDeviceRequired(true)
                }
            }

            kg.init(builder.build())
            kg.generateKey()
        } catch (_: Exception) {
            try {
                keyStore.deleteEntry(keyAlias)
            } catch (_: Exception) {
            }
            null
        }
    }

    private fun generateStandardTeeKey(): SecretKey {
        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val builder = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(false)
        }

        kg.init(builder.build())
        return kg.generateKey()
    }

    fun encryptWithHardwareKey(plainBytes: ByteArray, aad: ByteArray? = null): Pair<ByteArray, ByteArray> {
        val key = getOrCreateHardwareKey()
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        if (aad != null && aad.isNotEmpty()) {
            cipher.updateAAD(aad)
        }
        val iv = cipher.iv
        val encrypted = cipher.doFinal(plainBytes)
        return Pair(iv, encrypted)
    }

    fun decryptWithHardwareKey(iv: ByteArray, encryptedBytes: ByteArray, aad: ByteArray? = null): ByteArray {
        val key = getOrCreateHardwareKey()
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        val spec = GCMParameterSpec(GCM_TAG_BITS, iv)
        cipher.init(Cipher.DECRYPT_MODE, key, spec)
        if (aad != null && aad.isNotEmpty()) {
            cipher.updateAAD(aad)
        }
        return cipher.doFinal(encryptedBytes)
    }

    /**
     * 查询当前别名对应硬件密钥的实际隔离等级（若尚未初始化密钥则返回 UNKNOWN，不产生副作用）
     */
    fun getKeySecurityLevel(): SecurityLevel {
        return try {
            if (!keyStore.containsAlias(keyAlias)) {
                return SecurityLevel.UNKNOWN
            }
            val key = keyStore.getKey(keyAlias, null) as? SecretKey ?: return SecurityLevel.UNKNOWN
            val factory = SecretKeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
            val keyInfo = factory.getKeySpec(key, KeyInfo::class.java) as? KeyInfo
                ?: return SecurityLevel.UNKNOWN

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                when (keyInfo.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> SecurityLevel.STRONGBOX
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
                    KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> SecurityLevel.TEE
                    KeyProperties.SECURITY_LEVEL_SOFTWARE -> SecurityLevel.SOFTWARE
                    else -> SecurityLevel.UNKNOWN
                }
            } else {
                @Suppress("DEPRECATION")
                if (keyInfo.isInsideSecureHardware) SecurityLevel.TEE else SecurityLevel.SOFTWARE
            }
        } catch (_: Exception) {
            SecurityLevel.UNKNOWN
        }
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128
        private val aliasLocks = ConcurrentHashMap<String, Any>()
        private val unlockedEnforcementByAlias = ConcurrentHashMap<String, Boolean>()

        internal fun lockFor(alias: String): Any = aliasLocks.computeIfAbsent(alias) { Any() }
    }
}
