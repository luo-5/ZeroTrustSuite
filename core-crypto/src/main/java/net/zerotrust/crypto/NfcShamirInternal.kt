package net.zerotrust.crypto

import java.nio.ByteBuffer
import java.security.MessageDigest
import java.util.Arrays
import java.util.zip.CRC32

internal object NfcShamirInternal {

    const val HEADER_SIZE = 11
    const val CRC_SIZE = 4
    const val INNER_MODE_PLAIN: Byte = 0x00
    const val INNER_MODE_PASSPHRASE: Byte = 0x01

    fun buildAadV1(appScope: NfcShamirCodec.AppScope): ByteArray =
        "ZT_NFC_SHAMIR_V1:${appScope.code}".toByteArray(Charsets.UTF_8)

    fun buildAadV2(
        appScope: NfcShamirCodec.AppScope,
        setId: Int,
        threshold: Int,
        totalShares: Int
    ): ByteArray =
        "ZT_NFC_SHAMIR_V2:${appScope.code}:$setId:$threshold:$totalShares".toByteArray(Charsets.UTF_8)

    fun computeShortChecksumV1(appScope: NfcShamirCodec.AppScope, data: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update("ZT_SHAMIR_PLAIN_CHK_V1:".toByteArray(Charsets.UTF_8))
        md.update(appScope.code)
        md.update(data)
        return md.digest().copyOfRange(0, 4)
    }

    fun computeShortChecksumV2(
        appScope: NfcShamirCodec.AppScope,
        setId: Int,
        threshold: Int,
        totalShares: Int,
        data: ByteArray
    ): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        md.update("ZT_SHAMIR_PLAIN_CHK_V2:${appScope.code}:$setId:$threshold:$totalShares:".toByteArray(Charsets.UTF_8))
        md.update(data)
        return md.digest().copyOfRange(0, 4)
    }

    fun computeCrc32(bytes: ByteArray, offset: Int = 0, length: Int = bytes.size): Int {
        val crc = CRC32()
        crc.update(bytes, offset, length)
        return crc.value.toInt()
    }

    fun reconstructSyncKey(
        collectedShares: List<NfcShamirCodec.ParsedShareHeader>,
        expectedScope: NfcShamirCodec.AppScope,
        passphraseChars: CharArray? = null,
        argon2Iterations: Int = 3,
        argon2MemoryKb: Int = 65536,
        argon2Parallelism: Int = 4
    ): NfcShamirCodec.ReconstructResult {
        if (collectedShares.isEmpty()) {
            return NfcShamirCodec.ReconstructResult.Failure("尚未读取到任何密钥分片卡")
        }

        val first = collectedShares.first()
        if (first.appScope != expectedScope) {
            return NfcShamirCodec.ReconstructResult.Failure(
                "卡片作用域不匹配：该卡片属于 ${first.appScope.label}，无法用于 ${expectedScope.label}"
            )
        }

        val uniqueIndices = HashSet<Int>()
        for (item in collectedShares) {
            if (item.appScope != first.appScope ||
                item.setId != first.setId ||
                item.threshold != first.threshold ||
                item.totalShares != first.totalShares ||
                item.frameVersion != first.frameVersion
            ) {
                return NfcShamirCodec.ReconstructResult.Failure(
                    "检测到不同批次或不同版本的卡片（批次号 ${item.setIdHex()} != ${first.setIdHex()}），请使用同一套分片卡"
                )
            }
            if (!uniqueIndices.add(item.shareIndex)) {
                return NfcShamirCodec.ReconstructResult.Failure("重复刷入了同一张分片卡 (#${item.shareIndex})")
            }
        }

        if (collectedShares.size < first.threshold) {
            return NfcShamirCodec.ReconstructResult.Failure(
                "分片数量不足：当前已集齐 ${collectedShares.size} / ${first.threshold} 张"
            )
        }

        val sharesToCombine = collectedShares.take(first.threshold).map {
            ShamirSecretSharing.Share(it.shareIndex, it.shareData)
        }
        val innerPayload = try {
            ShamirSecretSharing.combine(sharesToCombine)
        } catch (e: Exception) {
            return NfcShamirCodec.ReconstructResult.Failure("Shamir 拉格朗日插值重构失败: ${e.message}")
        }

        var plainKeyBytes: ByteArray? = null
        try {
            if (innerPayload.isEmpty()) {
                return NfcShamirCodec.ReconstructResult.Failure("重构后的内部载荷为空")
            }
            return when (innerPayload[0]) {
                INNER_MODE_PLAIN -> decodePlainInner(innerPayload, first).also {
                    if (it is NfcShamirCodec.ReconstructResult.Success) plainKeyBytes = null
                }

                INNER_MODE_PASSPHRASE -> decodePassphraseInner(
                    innerPayload = innerPayload,
                    first = first,
                    passphraseChars = passphraseChars,
                    argon2Iterations = argon2Iterations,
                    argon2MemoryKb = argon2MemoryKb,
                    argon2Parallelism = argon2Parallelism
                )

                else -> NfcShamirCodec.ReconstructResult.Failure(
                    "未知的分片封装格式: 0x${"%02x".format(innerPayload[0])}（可能存在分片损坏）"
                )
            }
        } finally {
            Arrays.fill(innerPayload, 0.toByte())
            plainKeyBytes?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    private fun decodePlainInner(
        innerPayload: ByteArray,
        first: NfcShamirCodec.ParsedShareHeader
    ): NfcShamirCodec.ReconstructResult {
        if (innerPayload.size < 1 + 2 + SyncKeyStore.MIN_KEY_LENGTH + 4) {
            return NfcShamirCodec.ReconstructResult.Failure("分片数据校验失败（载荷长度异常）")
        }
        val buf = ByteBuffer.wrap(innerPayload, 1, innerPayload.size - 1)
        val keyLen = buf.short.toInt() and 0xFFFF
        if (keyLen < SyncKeyStore.MIN_KEY_LENGTH || buf.remaining() != keyLen + 4) {
            return NfcShamirCodec.ReconstructResult.Failure("分片重构完整性校验失败（卡片可能已损坏或不属于同一套密钥）")
        }
        val plainKeyBytes = ByteArray(keyLen)
        return try {
            buf.get(plainKeyBytes)
            val storedChecksum = ByteArray(4)
            buf.get(storedChecksum)
            val calcChecksum = if (first.frameVersion == NfcShamirCodec.FRAME_VERSION_V2) {
                computeShortChecksumV2(first.appScope, first.setId, first.threshold, first.totalShares, plainKeyBytes)
            } else {
                computeShortChecksumV1(first.appScope, plainKeyBytes)
            }
            if (!MessageDigest.isEqual(storedChecksum, calcChecksum)) {
                NfcShamirCodec.ReconstructResult.Failure("SHA-256 完整性校验未通过：分片数据可能已损坏或帧头被篡改")
            } else {
                NfcShamirCodec.ReconstructResult.Success(CharUtils.utf8BytesToChars(plainKeyBytes), first.appScope)
            }
        } finally {
            Arrays.fill(plainKeyBytes, 0.toByte())
        }
    }

    private fun decodePassphraseInner(
        innerPayload: ByteArray,
        first: NfcShamirCodec.ParsedShareHeader,
        passphraseChars: CharArray?,
        argon2Iterations: Int,
        argon2MemoryKb: Int,
        argon2Parallelism: Int
    ): NfcShamirCodec.ReconstructResult {
        if (innerPayload.size < 1 + Argon2Kdf.DEFAULT_SALT_LENGTH + 1 + 12 + 16 + 1) {
            return NfcShamirCodec.ReconstructResult.Failure("口令加固分片载荷长度异常")
        }
        if (passphraseChars == null || passphraseChars.isEmpty()) {
            return NfcShamirCodec.ReconstructResult.PassphraseRequired(first.appScope, first.setId)
        }
        val cleanPass = CharUtils.trimChars(passphraseChars)
        var plainKeyBytes: ByteArray? = null
        return try {
            val salt = innerPayload.copyOfRange(1, 1 + Argon2Kdf.DEFAULT_SALT_LENGTH)
            val aeadPayload = innerPayload.copyOfRange(1 + Argon2Kdf.DEFAULT_SALT_LENGTH, innerPayload.size)
            if (first.frameVersion == NfcShamirCodec.FRAME_VERSION_V2 &&
                (aeadPayload.isEmpty() || aeadPayload[0] != AeadCipher.CIPHER_VERSION_V2)
            ) {
                return NfcShamirCodec.ReconstructResult.Failure("V2 卡片密文版本字节异常，已拒绝潜在降级篡改")
            }
            val derivedKey = Argon2Kdf.deriveKey(
                passwordChars = cleanPass,
                salt = salt,
                iterations = argon2Iterations,
                memoryKb = argon2MemoryKb,
                parallelism = argon2Parallelism
            )
            plainKeyBytes = derivedKey.use { dk ->
                if (first.frameVersion == NfcShamirCodec.FRAME_VERSION_V2) {
                    val aadV2 = buildAadV2(first.appScope, first.setId, first.threshold, first.totalShares)
                    AeadCipher.decryptV2(aeadPayload, dk, aadV2)
                } else {
                    val aadV1 = buildAadV1(first.appScope)
                    AeadCipher.decrypt(aeadPayload, dk, aadV1)
                }
            }
            val chars = CharUtils.utf8BytesToChars(plainKeyBytes)
            if (chars.size < SyncKeyStore.MIN_KEY_LENGTH) {
                Arrays.fill(chars, '\u0000')
                NfcShamirCodec.ReconstructResult.Failure("解密后的密钥格式异常")
            } else {
                NfcShamirCodec.ReconstructResult.Success(chars, first.appScope)
            }
        } catch (_: SecurityException) {
            NfcShamirCodec.ReconstructResult.Failure("恢复口令错误或卡片数据/帧头已被篡改")
        } finally {
            Arrays.fill(cleanPass, '\u0000')
            plainKeyBytes?.let { Arrays.fill(it, 0.toByte()) }
        }
    }
}
