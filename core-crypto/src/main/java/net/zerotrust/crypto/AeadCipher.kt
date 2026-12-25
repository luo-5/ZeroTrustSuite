package net.zerotrust.crypto

import java.nio.ByteBuffer
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * AEAD (Authenticated Encryption with Associated Data) 认证对称加密器
 * 采用 AES-256-GCM，具有 128 位消息认证标签（MAC）。
 * - V1 (0x01): 兼容历史格式与可选 AAD（如旧版离线备份与 NFC V1 协议）
 * - V2 (0x02): 强制要求非空 AAD 绑定上下文（防止跨类型/跨头密文替换）
 */
object AeadCipher {
    private const val AES_GCM_ALGO = "AES/GCM/NoPadding"
    private const val AES_KEY_LENGTH_BYTES = 32
    private const val GCM_TAG_LENGTH_BITS = 128
    private const val GCM_IV_LENGTH_BYTES = 12

    const val CIPHER_VERSION_V1: Byte = 0x01
    const val CIPHER_VERSION_V2: Byte = 0x02

    private val secureRandom = SecureRandom()

    /**
     * V1 加密数据（输出版本 0x01，保持与历史备份及 NFC V1 100% 兼容）
     * 输出二进制格式: [1字节版本号 0x01][12字节随机IV][密文 + 16字节GCM认证Tag]
     */
    fun encrypt(plainText: ByteArray, key: SecureBytes, associatedData: ByteArray? = null): ByteArray {
        return encryptInternal(
            version = CIPHER_VERSION_V1,
            plainText = plainText,
            key = key,
            associatedData = associatedData
        )
    }

    /**
     * V2 强上下文绑定加密（输出版本 0x02，强制要求非空 associatedData）
     * 输出二进制格式: [1字节版本号 0x02][12字节随机IV][密文 + 16字节GCM认证Tag]
     */
    fun encryptV2(plainText: ByteArray, key: SecureBytes, associatedData: ByteArray): ByteArray {
        require(associatedData.isNotEmpty()) {
            "AeadCipher V2 requires non-empty associatedData (AAD)."
        }
        return encryptInternal(
            version = CIPHER_VERSION_V2,
            plainText = plainText,
            key = key,
            associatedData = associatedData
        )
    }

    private fun encryptInternal(
        version: Byte,
        plainText: ByteArray,
        key: SecureBytes,
        associatedData: ByteArray?
    ): ByteArray {
        check(!key.isDestroyed) { "SecureBytes has already been destroyed" }
        return key.useBytes { rawKey ->
            validateAes256Key(rawKey)
            val iv = ByteArray(GCM_IV_LENGTH_BYTES)
            secureRandom.nextBytes(iv)

            val cipher = Cipher.getInstance(AES_GCM_ALGO)
            val keySpec = SecretKeySpec(rawKey, "AES")
            val spec = GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv)
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, spec)

            if (associatedData != null && associatedData.isNotEmpty()) {
                cipher.updateAAD(associatedData)
            }

            val cipherBytes = cipher.doFinal(plainText)

            val buffer = ByteBuffer.allocate(1 + GCM_IV_LENGTH_BYTES + cipherBytes.size)
            buffer.put(version)
            buffer.put(iv)
            buffer.put(cipherBytes)
            buffer.array()
        }
    }

    /**
     * 强制 V2 (0x02) 解密：明确要求密文头字节必须为 0x02 且非空 associatedData，防止头字节降级篡改。
     */
    fun decryptV2(encryptedPayload: ByteArray, key: SecureBytes, associatedData: ByteArray): ByteArray {
        require(associatedData.isNotEmpty()) {
            "AeadCipher V2 requires non-empty associatedData (AAD)."
        }
        if (encryptedPayload.isEmpty() || encryptedPayload[0] != CIPHER_VERSION_V2) {
            throw SecurityException("AEAD V2 decryption requires version byte 0x02.")
        }
        return decrypt(encryptedPayload, key, associatedData)
    }

    /**
     * 解密数据（自动兼容 V1 0x01 与 V2 0x02）
     * - V2 (0x02) 密文强制要求非空 associatedData，否则直接拒绝抛出 SecurityException
     * - 若密码错误、AAD 不匹配或密文遭受篡改，立即抛出 SecurityException
     */
    fun decrypt(encryptedPayload: ByteArray, key: SecureBytes, associatedData: ByteArray? = null): ByteArray {
        check(!key.isDestroyed) { "SecureBytes has already been destroyed" }
        if (encryptedPayload.size < 1 + GCM_IV_LENGTH_BYTES + (GCM_TAG_LENGTH_BITS / 8)) {
            throw SecurityException("Payload too short or corrupt.")
        }

        val buffer = ByteBuffer.wrap(encryptedPayload)
        val version = buffer.get()
        when (version) {
            CIPHER_VERSION_V1 -> Unit
            CIPHER_VERSION_V2 -> {
                if (associatedData == null || associatedData.isEmpty()) {
                    throw SecurityException("AEAD V2 requires non-empty associatedData (AAD).")
                }
            }
            else -> throw SecurityException("Unsupported cipher version: $version")
        }

        val iv = ByteArray(GCM_IV_LENGTH_BYTES)
        buffer.get(iv)

        val cipherBytes = ByteArray(buffer.remaining())
        buffer.get(cipherBytes)

        return key.useBytes { rawKey ->
            validateAes256Key(rawKey)
            val cipher = Cipher.getInstance(AES_GCM_ALGO)
            val keySpec = SecretKeySpec(rawKey, "AES")
            val spec = GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv)
            cipher.init(Cipher.DECRYPT_MODE, keySpec, spec)

            if (associatedData != null && associatedData.isNotEmpty()) {
                cipher.updateAAD(associatedData)
            }

            try {
                cipher.doFinal(cipherBytes)
            } catch (e: Exception) {
                throw SecurityException("AEAD authentication verification failed! Data tampered or wrong key.", e)
            }
        }
    }

    private fun validateAes256Key(rawKey: ByteArray) {
        require(rawKey.size == AES_KEY_LENGTH_BYTES) {
            "AES-256 key must be exactly $AES_KEY_LENGTH_BYTES bytes, got ${rawKey.size}"
        }
        var nonZeroAcc = 0
        for (b in rawKey) {
            nonZeroAcc = nonZeroAcc or (b.toInt() and 0xFF)
        }
        require(nonZeroAcc != 0) {
            "AES-256 key must not be all-zero bytes."
        }
    }
}
