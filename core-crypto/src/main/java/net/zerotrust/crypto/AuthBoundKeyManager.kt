package net.zerotrust.crypto

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricPrompt
import java.security.KeyStore
import java.security.UnrecoverableKeyException
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * 强生物识别硬件密钥失效异常（例如系统录入新指纹/面容或清空生物凭据后触发 KeyPermanentlyInvalidatedException）
 */
class BiometricKeyInvalidatedException(
    message: String,
    cause: Throwable? = null
) : SecurityException(message, cause)

/**
 * 可选强生物识别绑定密钥封装器 (BiometricPrompt.CryptoObject Hardware Key Wrapping)
 * - 强制 setUserAuthenticationRequired(true)，每次加解密均需通过硬件强生物识别解锁（API 30+ AUTH_BIOMETRIC_STRONG，timeout=0；API 26..29 validity=-1）。
 * - 若系统生物凭据变更导致 KeyPermanentlyInvalidatedException，统一转换为 BiometricKeyInvalidatedException 供上层安全重置。
 */
class AuthBoundKeyManager(
    private val keyAlias: String = "ZT_AuthBound_Wrapping_Key"
) {
    private val keyStore: KeyStore by lazy {
        KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
    }

    fun hasBoundKey(): Boolean {
        return try {
            keyStore.containsAlias(keyAlias)
        } catch (_: Exception) {
            false
        }
    }

    fun deleteBoundKey() {
        try {
            if (keyStore.containsAlias(keyAlias)) {
                keyStore.deleteEntry(keyAlias)
            }
        } catch (_: Exception) {
        }
    }

    fun getOrCreateBoundKey(): SecretKey {
        synchronized(lockFor(keyAlias)) {
            if (keyStore.containsAlias(keyAlias)) {
                val entry = try {
                    keyStore.getEntry(keyAlias, null) as? KeyStore.SecretKeyEntry
                } catch (e: UnrecoverableKeyException) {
                    throw BiometricKeyInvalidatedException(
                        "系统生物识别凭据已变更，强绑定密钥已不可恢复，请重新启用生物识别保护",
                        e
                    )
                }
                if (entry != null) return entry.secretKey
            }
            return generateBoundKeyWithFallback()
        }
    }

    private fun generateBoundKeyWithFallback(): SecretKey {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            tryGenerateBoundKey(useStrongBox = true)?.let { return it }
        }
        return tryGenerateBoundKey(useStrongBox = false)
            ?: throw SecurityException("无法生成强生物识别绑定硬件密钥 ($keyAlias)")
    }

    private fun tryGenerateBoundKey(useStrongBox: Boolean): SecretKey? {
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
                .setUserAuthenticationRequired(true)
                .setInvalidatedByBiometricEnrollment(true)

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            } else {
                @Suppress("DEPRECATION")
                builder.setUserAuthenticationValidityDurationSeconds(-1)
            }

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                builder.setIsStrongBoxBacked(useStrongBox)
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

    /**
     * 创建用于封装（加密）秘密的 BiometricPrompt.CryptoObject
     */
    fun createEncryptCryptoObject(): BiometricPrompt.CryptoObject {
        val key = try {
            getOrCreateBoundKey()
        } catch (e: UnrecoverableKeyException) {
            throw BiometricKeyInvalidatedException(
                "系统生物识别凭据已变更，强绑定密钥已永久失效，请重新启用生物识别保护",
                e
            )
        }
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        try {
            cipher.init(Cipher.ENCRYPT_MODE, key)
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw BiometricKeyInvalidatedException(
                "系统生物识别凭据已变更，强绑定密钥已永久失效，请重新启用生物识别保护",
                e
            )
        } catch (e: UnrecoverableKeyException) {
            throw BiometricKeyInvalidatedException(
                "系统生物识别凭据已变更，强绑定密钥已不可恢复，请重新启用生物识别保护",
                e
            )
        }
        return BiometricPrompt.CryptoObject(cipher)
    }

    /**
     * 创建用于解封（解密）已封装秘密帧的 BiometricPrompt.CryptoObject
     */
    fun createDecryptCryptoObject(wrappedFrame: ByteArray): BiometricPrompt.CryptoObject {
        val (iv, _) = KeystoreBlobStore.unpackFrameV2(wrappedFrame)
        val key = synchronized(lockFor(keyAlias)) {
            val entry = try {
                keyStore.getEntry(keyAlias, null) as? KeyStore.SecretKeyEntry
            } catch (e: UnrecoverableKeyException) {
                throw BiometricKeyInvalidatedException(
                    "系统生物识别凭据已变更，强绑定密钥已不可恢复，请重新启用生物识别保护",
                    e
                )
            } ?: throw IllegalStateException("未找到强生物识别绑定密钥 ($keyAlias)")
            entry.secretKey
        }
        val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
        try {
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw BiometricKeyInvalidatedException(
                "系统生物识别凭据已变更，强绑定密钥已永久失效，请重新启用生物识别保护",
                e
            )
        } catch (e: UnrecoverableKeyException) {
            throw BiometricKeyInvalidatedException(
                "系统生物识别凭据已变更，强绑定密钥已不可恢复，请重新启用生物识别保护",
                e
            )
        }
        return BiometricPrompt.CryptoObject(cipher)
    }

    /**
     * 使用经 BiometricPrompt 认证通过的加密 Cipher 封装敏感字节，返回 V2 二进制帧。
     * 强制要求非空 purposeAad（aad），防止跨用途密文替换。
     */
    fun wrapSecret(cipher: Cipher, plainSecret: ByteArray, aad: ByteArray?): ByteArray {
        require(aad != null && aad.isNotEmpty()) {
            "AuthBoundKeyManager.wrapSecret requires non-empty purposeAad"
        }
        return try {
            cipher.updateAAD(aad)
            val ciphertext = cipher.doFinal(plainSecret)
            val iv = cipher.iv
            KeystoreBlobStore.packFrameV2(iv, ciphertext)
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw BiometricKeyInvalidatedException("生物识别绑定密钥已永久失效", e)
        } catch (e: UnrecoverableKeyException) {
            throw BiometricKeyInvalidatedException("生物识别绑定密钥已不可恢复", e)
        } catch (e: Exception) {
            throw SecurityException("生物识别绑定密钥封装失败", e)
        }
    }

    /**
     * 使用经 BiometricPrompt 认证通过的解密 Cipher 解封 V2 二进制帧，返回原始敏感字节。
     * 强制要求非空 purposeAad（aad），与封装时绑定域严格一致。
     */
    fun unwrapSecret(cipher: Cipher, wrappedFrame: ByteArray, aad: ByteArray?): ByteArray {
        require(aad != null && aad.isNotEmpty()) {
            "AuthBoundKeyManager.unwrapSecret requires non-empty purposeAad"
        }
        val (_, ciphertext) = KeystoreBlobStore.unpackFrameV2(wrappedFrame)
        return try {
            cipher.updateAAD(aad)
            cipher.doFinal(ciphertext)
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw BiometricKeyInvalidatedException("生物识别绑定密钥已永久失效", e)
        } catch (e: UnrecoverableKeyException) {
            throw BiometricKeyInvalidatedException("生物识别绑定密钥已不可恢复", e)
        } catch (e: Exception) {
            throw SecurityException("生物识别绑定密钥解封失败", e)
        }
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128
        private val aliasLocks = ConcurrentHashMap<String, Any>()

        private fun lockFor(alias: String): Any = aliasLocks.computeIfAbsent(alias) { Any() }
    }
}
