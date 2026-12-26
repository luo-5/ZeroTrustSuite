package net.zerotrust.authenticator.nfc

import net.zerotrust.authenticator.TotpAccount
import net.zerotrust.crypto.AeadCipher
import net.zerotrust.crypto.Argon2Kdf
import net.zerotrust.crypto.CharUtils
import net.zerotrust.crypto.WipeableByteArrayOutputStream
import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.Arrays

/**
 * 适配 NTAG216（868 字节 NDEF）的离线全量 2FA 紧凑二进制加密与自动分卷编解码器（V2 默认写入 + V1 只读兼容）
 */
object NfcCompactVaultCodec {

    const val NDEF_DOMAIN = "zt"
    const val NDEF_TYPE = "v"
    const val NTAG216_MAX_NDEF_BYTES = 868
    const val DEFAULT_MAX_PAYLOAD_PER_CARD = 850

    private const val MAGIC_0: Byte = 0x5A // 'Z'
    private const val MAGIC_1: Byte = 0x56 // 'V'
    const val FRAME_VERSION_V1: Byte = 0x01
    const val FRAME_VERSION_V2: Byte = 0x02
    private const val SHARD_HEADER_SIZE = 10
    private const val CRC_SIZE = 4
    private const val MAX_SHARDS = 16

    private val secureRandom = SecureRandom()

    data class VaultSizeEstimate(
        val accountCount: Int,
        val rawBinaryBytes: Int,
        val compressedBytes: Int,
        val totalEncryptedBlobBytes: Int,
        val cardsRequired: Int,
        val firstCardNdefBytes: Int
    )

    data class EncodedVaultCard(
        val setId: Int,
        val partIndex: Int,
        val totalParts: Int,
        val payloadBytes: ByteArray,
        val frameVersion: Byte = FRAME_VERSION_V2
    ) {
        val estimatedNdefBytes: Int get() = estimateNdefSize(payloadBytes.size)
        fun setIdHex(): String = "%08X".format(setId)
        fun wipe() { Arrays.fill(payloadBytes, 0.toByte()) }

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is EncodedVaultCard) return false
            return setId == other.setId &&
                partIndex == other.partIndex &&
                totalParts == other.totalParts &&
                frameVersion == other.frameVersion &&
                payloadBytes.contentEquals(other.payloadBytes)
        }

        override fun hashCode(): Int {
            var h = setId
            h = 31 * h + partIndex
            h = 31 * h + totalParts
            h = 31 * h + frameVersion.toInt()
            h = 31 * h + payloadBytes.contentHashCode()
            return h
        }
    }

    data class ParsedVaultShard(
        val setId: Int,
        val partIndex: Int,
        val totalParts: Int,
        val sliceBytes: ByteArray,
        val frameVersion: Byte = FRAME_VERSION_V2
    ) {
        fun setIdHex(): String = "%08X".format(setId)
        fun wipe() { Arrays.fill(sliceBytes, 0.toByte()) }

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is ParsedVaultShard) return false
            return setId == other.setId &&
                partIndex == other.partIndex &&
                totalParts == other.totalParts &&
                frameVersion == other.frameVersion &&
                sliceBytes.contentEquals(other.sliceBytes)
        }

        override fun hashCode(): Int {
            var h = setId
            h = 31 * h + partIndex
            h = 31 * h + totalParts
            h = 31 * h + frameVersion.toInt()
            h = 31 * h + sliceBytes.contentHashCode()
            return h
        }
    }

    fun estimateNdefSize(payloadBytes: Int): Int =
        payloadBytes + if (payloadBytes < 256) 7 else 10

    fun estimateSize(
        accounts: List<TotpAccount>,
        maxPayloadPerCard: Int = DEFAULT_MAX_PAYLOAD_PER_CARD
    ): VaultSizeEstimate {
        require(maxPayloadPerCard >= SHARD_HEADER_SIZE + CRC_SIZE + 64) { "单卡容量设置过小" }
        val raw = serializeAccountsBinary(accounts)
        val compressed = NfcCompactCodecV1Legacy.packWithOptimalCompression(raw)
        try {
            val encBlobSize = Argon2Kdf.DEFAULT_SALT_LENGTH + 1 + 12 + compressed.size + 16
            val maxSlice = (maxPayloadPerCard - SHARD_HEADER_SIZE - CRC_SIZE).coerceAtLeast(64)
            val cards = ((encBlobSize + maxSlice - 1) / maxSlice).coerceAtLeast(1)
            val firstSlice = minOf(encBlobSize, maxSlice)
            val firstPayload = SHARD_HEADER_SIZE + firstSlice + CRC_SIZE
            return VaultSizeEstimate(
                accountCount = accounts.size,
                rawBinaryBytes = raw.size,
                compressedBytes = compressed.size,
                totalEncryptedBlobBytes = encBlobSize,
                cardsRequired = cards,
                firstCardNdefBytes = estimateNdefSize(firstPayload)
            )
        } finally {
            Arrays.fill(raw, 0.toByte())
            Arrays.fill(compressed, 0.toByte())
        }
    }

    fun encodeEncryptedVaultCards(
        accounts: List<TotpAccount>,
        passphraseChars: CharArray,
        maxPayloadPerCard: Int = DEFAULT_MAX_PAYLOAD_PER_CARD,
        argon2Iterations: Int = 3,
        argon2MemoryKb: Int = 65536,
        argon2Parallelism: Int = 4
    ): List<EncodedVaultCard> {
        require(accounts.isNotEmpty()) { "当前没有可备份的 2FA 账号" }
        val cleanPass = CharUtils.trimChars(passphraseChars)
        var rawBinary: ByteArray? = null
        var packedPlain: ByteArray? = null
        try {
            require(cleanPass.size >= 6) { "加密口令长度不能少于 6 位" }
            rawBinary = serializeAccountsBinary(accounts)
            packedPlain = NfcCompactCodecV1Legacy.packWithOptimalCompression(rawBinary)

            val maxSlice = maxPayloadPerCard - SHARD_HEADER_SIZE - CRC_SIZE
            require(maxSlice >= 64) { "单卡容量设置过小" }

            val expectedEncLen = Argon2Kdf.DEFAULT_SALT_LENGTH + 1 + 12 + packedPlain.size + 16
            val totalParts = (expectedEncLen + maxSlice - 1) / maxSlice
            require(totalParts <= MAX_SHARDS) {
                "备份体积过大（需 $totalParts 张卡，超过上限 $MAX_SHARDS 张），建议改用本地 .ztbak 文件备份"
            }

            val setId = secureRandom.nextInt()
            val salt = Argon2Kdf.generateSalt()
            val key = Argon2Kdf.deriveKey(
                passwordChars = cleanPass,
                salt = salt,
                iterations = argon2Iterations,
                memoryKb = argon2MemoryKb,
                parallelism = argon2Parallelism
            )
            val aeadBytes = key.use { dk ->
                AeadCipher.encryptV2(packedPlain, dk, buildVaultAadV2(setId, totalParts))
            }

            val encBlob = ByteBuffer.allocate(salt.size + aeadBytes.size).apply {
                put(salt)
                put(aeadBytes)
            }.array()

            return (1..totalParts).map { partIdx ->
                val start = (partIdx - 1) * maxSlice
                val end = minOf(start + maxSlice, encBlob.size)
                val sliceLen = end - start

                val withoutCrc = ByteBuffer.allocate(SHARD_HEADER_SIZE + sliceLen).apply {
                    put(MAGIC_0)
                    put(MAGIC_1)
                    put(FRAME_VERSION_V2)
                    put(0x00.toByte())
                    putInt(setId)
                    put(partIdx.toByte())
                    put(totalParts.toByte())
                    put(encBlob, start, sliceLen)
                }.array()

                val crc = NfcCompactCodecV1Legacy.computeCrc32(withoutCrc)
                val fullFrame = ByteBuffer.allocate(withoutCrc.size + CRC_SIZE).apply {
                    put(withoutCrc)
                    putInt(crc)
                }.array()

                EncodedVaultCard(setId, partIdx, totalParts, fullFrame, FRAME_VERSION_V2)
            }
        } finally {
            Arrays.fill(cleanPass, '\u0000')
            rawBinary?.let { Arrays.fill(it, 0.toByte()) }
            packedPlain?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    fun parseVaultShardFrame(frameBytes: ByteArray): Result<ParsedVaultShard> {
        return try {
            if (frameBytes.size < SHARD_HEADER_SIZE + 1 + CRC_SIZE) {
                return Result.failure(IllegalArgumentException("卡片数据长度异常，非有效的离线 2FA 冷备卡"))
            }
            if (frameBytes[0] != MAGIC_0 || frameBytes[1] != MAGIC_1) {
                return Result.failure(IllegalArgumentException("该卡片不是离线 2FA 冷备卡 (Magic 不匹配)"))
            }
            val version = frameBytes[2]
            if (version != FRAME_VERSION_V1 && version != FRAME_VERSION_V2) {
                return Result.failure(IllegalArgumentException("不支持的离线冷备卡版本: $version"))
            }

            val bodyLen = frameBytes.size - CRC_SIZE
            val expectedCrc = ByteBuffer.wrap(frameBytes, bodyLen, CRC_SIZE).int
            val actualCrc = NfcCompactCodecV1Legacy.computeCrc32(frameBytes, 0, bodyLen)
            if (expectedCrc != actualCrc) {
                return Result.failure(SecurityException("卡片 CRC32 校验失败（数据可能损坏）"))
            }

            val buf = ByteBuffer.wrap(frameBytes, 4, bodyLen - 4)
            val setId = buf.int
            val partIdx = buf.get().toInt() and 0xFF
            val totalParts = buf.get().toInt() and 0xFF
            if (totalParts !in 1..MAX_SHARDS || partIdx !in 1..totalParts) {
                return Result.failure(IllegalArgumentException("分卷参数非法 ($partIdx / $totalParts)"))
            }

            val slice = ByteArray(buf.remaining())
            buf.get(slice)
            Result.success(ParsedVaultShard(setId, partIdx, totalParts, slice, version))
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    fun decodeEncryptedVaultCards(
        shards: List<ParsedVaultShard>,
        passphraseChars: CharArray,
        argon2Iterations: Int = 3,
        argon2MemoryKb: Int = 65536,
        argon2Parallelism: Int = 4
    ): Result<List<TotpAccount>> {
        if (shards.isEmpty()) return Result.failure(IllegalArgumentException("尚未读取任何离线 2FA 冷备卡"))
        val first = shards.first()
        val byIndex = HashMap<Int, ParsedVaultShard>(shards.size)
        for (s in shards) {
            if (s.setId != first.setId || s.totalParts != first.totalParts || s.frameVersion != first.frameVersion) {
                return Result.failure(IllegalArgumentException("检测到不同批次或版本的冷备卡（${s.setIdHex()} ≠ ${first.setIdHex()}）"))
            }
            byIndex[s.partIndex] = s
        }
        if (byIndex.size < first.totalParts) {
            return Result.failure(IllegalStateException("分卷尚未集齐：已读 ${byIndex.size} / ${first.totalParts} 张"))
        }

        val assembledStream = WipeableByteArrayOutputStream()
        var encBlob: ByteArray? = null
        val cleanPass = CharUtils.trimChars(passphraseChars)
        var packedPlain: ByteArray? = null
        var rawBinary: ByteArray? = null
        return try {
            for (i in 1..first.totalParts) {
                val part = byIndex[i]
                    ?: return Result.failure(IllegalStateException("缺少第 $i / ${first.totalParts} 张分卷卡"))
                assembledStream.write(part.sliceBytes)
            }
            encBlob = assembledStream.toByteArrayAndWipe()
            if (encBlob.size < Argon2Kdf.DEFAULT_SALT_LENGTH + 1 + 12 + 16 + 1) {
                return Result.failure(SecurityException("加密冷备数据不完整"))
            }

            if (first.frameVersion == FRAME_VERSION_V1) {
                return Result.success(
                    NfcCompactCodecV1Legacy.decryptV1Blob(
                        encBlob, cleanPass, argon2Iterations, argon2MemoryKb, argon2Parallelism
                    )
                )
            }

            val salt = encBlob.copyOfRange(0, Argon2Kdf.DEFAULT_SALT_LENGTH)
            val aeadBytes = encBlob.copyOfRange(Argon2Kdf.DEFAULT_SALT_LENGTH, encBlob.size)
            if (aeadBytes.isEmpty() || aeadBytes[0] != AeadCipher.CIPHER_VERSION_V2) {
                return Result.failure(SecurityException("V2 冷备卡要求 AEAD V2 (0x02) 密文"))
            }
            val key = Argon2Kdf.deriveKey(
                passwordChars = cleanPass,
                salt = salt,
                iterations = argon2Iterations,
                memoryKb = argon2MemoryKb,
                parallelism = argon2Parallelism
            )
            packedPlain = key.use { dk ->
                AeadCipher.decrypt(aeadBytes, dk, buildVaultAadV2(first.setId, first.totalParts))
            }
            rawBinary = NfcCompactCodecV1Legacy.unpackCompressed(packedPlain)
            Result.success(deserializeAccountsBinary(rawBinary))
        } catch (_: SecurityException) {
            Result.failure(SecurityException("解密口令错误或卡片密文/帧头已被篡改"))
        } catch (e: Exception) {
            Result.failure(e)
        } finally {
            assembledStream.close()
            encBlob?.let { Arrays.fill(it, 0.toByte()) }
            Arrays.fill(cleanPass, '\u0000')
            packedPlain?.let { Arrays.fill(it, 0.toByte()) }
            rawBinary?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    internal fun serializeAccountsBinary(accounts: List<TotpAccount>): ByteArray =
        NfcCompactBinaryCodecV2.serializeAccountsBinary(accounts)

    internal fun deserializeAccountsBinary(raw: ByteArray): List<TotpAccount> =
        NfcCompactBinaryCodecV2.deserializeAccountsBinary(raw)

    internal fun truncateUtf8BytesSafely(text: String, maxBytes: Int = 255): ByteArray =
        NfcCompactBinaryCodecV2.truncateUtf8BytesSafely(text, maxBytes)

    internal fun buildVaultAadV2(setId: Int, totalParts: Int): ByteArray =
        "ZT_NFC_VAULT_V2:$setId:$totalParts".toByteArray(Charsets.UTF_8)
}
