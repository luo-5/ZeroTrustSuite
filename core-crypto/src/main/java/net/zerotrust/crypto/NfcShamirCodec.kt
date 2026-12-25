package net.zerotrust.crypto

import java.nio.ByteBuffer
import java.security.SecureRandom
import java.util.Arrays

/**
 * ZeroTrustSuite NFC Shamir 同步密钥分片二进制编解码器（协议 ZT_SHAMIR_V1 / ZT_SHAMIR_V2）
 *
 * 专为 NTAG213（137 字节 NDEF 净荷）及 NTAG216（868 字节）设计的紧凑二进制帧：
 * NDEF External Type: "zt:s"（NDEF 短记录头 7 字节）
 * 帧布局（总头部+CRC 开销仅 15 字节）：
 * [0..1]   Magic: "ZS" (0x5A, 0x53)
 * [2]      Version: 0x01 (V1 历史兼容) / 0x02 (V2 完整帧头 AAD 强绑定)
 * [3]      AppScope: 0x01=AUTH, 0x02=NOTES
 * [4..7]   SetId (随机 32-bit，防止新旧批次分片混拼)
 * [8]      Threshold k (1..8)
 * [9]      TotalShares n (k..8)
 * [10]     ShareIndex i (1..n)
 * [11..11+L-1] ShareData (Shamir 分片体)
 * [11+L..14+L] CRC32 (4B Big-Endian，覆盖字节 0..(11+L-1))
 */
object NfcShamirCodec {

    const val NDEF_DOMAIN = "zt"
    const val NDEF_TYPE = "s"
    const val NDEF_HEADER_OVERHEAD_BYTES = 7
    const val NTAG213_MAX_NDEF_BYTES = 137

    private const val MAGIC_0: Byte = 0x5A
    private const val MAGIC_1: Byte = 0x53
    const val FRAME_VERSION_V1: Byte = 0x01
    const val FRAME_VERSION_V2: Byte = 0x02
    private const val HEADER_SIZE = NfcShamirInternal.HEADER_SIZE
    private const val CRC_SIZE = NfcShamirInternal.CRC_SIZE

    const val MIN_PASSPHRASE_LENGTH = 6
    private val secureRandom = SecureRandom()

    enum class AppScope(val code: Byte, val label: String) {
        AUTH(0x01, "ZT Auth (身份验证器)"),
        NOTES(0x02, "ZT Notes (安全记事本)");

        companion object {
            fun fromCode(code: Byte): AppScope {
                return entries.firstOrNull { it.code == code }
                    ?: throw IllegalArgumentException("未知的 NFC 密钥卡片作用域: 0x${"%02x".format(code)}")
            }
        }
    }

    data class EncodedShareCard(
        val setId: Int,
        val appScope: AppScope,
        val threshold: Int,
        val totalShares: Int,
        val shareIndex: Int,
        val payloadBytes: ByteArray,
        val frameVersion: Byte = FRAME_VERSION_V2
    ) {
        val estimatedNdefBytes: Int get() = payloadBytes.size + NDEF_HEADER_OVERHEAD_BYTES

        fun wipe() {
            Arrays.fill(payloadBytes, 0.toByte())
        }

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is EncodedShareCard) return false
            return setId == other.setId &&
                appScope == other.appScope &&
                threshold == other.threshold &&
                totalShares == other.totalShares &&
                shareIndex == other.shareIndex &&
                frameVersion == other.frameVersion &&
                payloadBytes.contentEquals(other.payloadBytes)
        }

        override fun hashCode(): Int {
            var h = setId
            h = 31 * h + appScope.hashCode()
            h = 31 * h + threshold
            h = 31 * h + totalShares
            h = 31 * h + shareIndex
            h = 31 * h + frameVersion.toInt()
            h = 31 * h + payloadBytes.contentHashCode()
            return h
        }
    }

    data class ParsedShareHeader(
        val setId: Int,
        val appScope: AppScope,
        val threshold: Int,
        val totalShares: Int,
        val shareIndex: Int,
        val shareData: ByteArray,
        val frameVersion: Byte = FRAME_VERSION_V1
    ) {
        fun setIdHex(): String = "%08X".format(setId)

        fun wipe() {
            Arrays.fill(shareData, 0.toByte())
        }

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is ParsedShareHeader) return false
            return setId == other.setId &&
                appScope == other.appScope &&
                threshold == other.threshold &&
                totalShares == other.totalShares &&
                shareIndex == other.shareIndex &&
                frameVersion == other.frameVersion &&
                shareData.contentEquals(other.shareData)
        }

        override fun hashCode(): Int {
            var h = setId
            h = 31 * h + appScope.hashCode()
            h = 31 * h + threshold
            h = 31 * h + totalShares
            h = 31 * h + shareIndex
            h = 31 * h + frameVersion.toInt()
            h = 31 * h + shareData.contentHashCode()
            return h
        }
    }

    sealed class ReconstructResult {
        data class Success(val syncKeyChars: CharArray, val appScope: AppScope) : ReconstructResult() {
            override fun equals(other: Any?): Boolean {
                if (this === other) return true
                if (other !is Success) return false
                return syncKeyChars.contentEquals(other.syncKeyChars) && appScope == other.appScope
            }

            override fun hashCode(): Int = 31 * syncKeyChars.contentHashCode() + appScope.hashCode()
        }

        data class PassphraseRequired(val appScope: AppScope, val setId: Int) : ReconstructResult()
        data class Failure(val reason: String) : ReconstructResult()
    }

    fun estimateNdefBytes(syncKeyUtf8Length: Int, passphraseProtected: Boolean): Int {
        val innerLen = if (passphraseProtected) {
            1 + Argon2Kdf.DEFAULT_SALT_LENGTH + 1 + 12 + syncKeyUtf8Length + 16
        } else {
            1 + 2 + syncKeyUtf8Length + 4
        }
        return NDEF_HEADER_OVERHEAD_BYTES + HEADER_SIZE + innerLen + CRC_SIZE
    }

    fun createShareCards(
        syncKeyChars: CharArray,
        appScope: AppScope,
        threshold: Int,
        totalShares: Int,
        passphraseChars: CharArray? = null,
        argon2Iterations: Int = 3,
        argon2MemoryKb: Int = 65536,
        argon2Parallelism: Int = 4,
        frameVersion: Byte = FRAME_VERSION_V2
    ): List<EncodedShareCard> {
        val cleanKey = CharUtils.trimChars(syncKeyChars)
        val keyBytes = CharUtils.charsToUtf8Bytes(cleanKey)
        Arrays.fill(cleanKey, '\u0000')

        var innerPayload: ByteArray? = null
        var shares: List<ShamirSecretSharing.Share>? = null
        try {
            require(frameVersion == FRAME_VERSION_V1 || frameVersion == FRAME_VERSION_V2) {
                "不支持的帧协议版本: $frameVersion"
            }
            require(keyBytes.size >= SyncKeyStore.MIN_KEY_LENGTH) {
                "同步密钥长度不能少于 ${SyncKeyStore.MIN_KEY_LENGTH} 位"
            }
            require(threshold in 1..8) { "门限值 k 必须在 1..8 之间" }
            require(totalShares in threshold..8) { "分片总数 n 必须在 $threshold..8 之间" }

            if (threshold == 1 && (passphraseChars == null || passphraseChars.isEmpty())) {
                throw IllegalArgumentException("单卡备份必须设置恢复口令，严禁明文裸写同步密钥")
            }

            val setId = secureRandom.nextInt()
            innerPayload = if (passphraseChars != null) {
                buildPassphraseInner(
                    keyBytes = keyBytes,
                    appScope = appScope,
                    setId = setId,
                    threshold = threshold,
                    totalShares = totalShares,
                    passphraseChars = passphraseChars,
                    argon2Iterations = argon2Iterations,
                    argon2MemoryKb = argon2MemoryKb,
                    argon2Parallelism = argon2Parallelism,
                    frameVersion = frameVersion
                )
            } else {
                val checksum = if (frameVersion == FRAME_VERSION_V2) {
                    NfcShamirInternal.computeShortChecksumV2(appScope, setId, threshold, totalShares, keyBytes)
                } else {
                    NfcShamirInternal.computeShortChecksumV1(appScope, keyBytes)
                }
                ByteBuffer.allocate(1 + 2 + keyBytes.size + 4).apply {
                    put(NfcShamirInternal.INNER_MODE_PLAIN)
                    putShort(keyBytes.size.toShort())
                    put(keyBytes)
                    put(checksum)
                }.array()
            }

            shares = ShamirSecretSharing.split(innerPayload, threshold, totalShares)
            return shares.map { share ->
                val frameWithoutCrc = ByteBuffer.allocate(HEADER_SIZE + share.data.size).apply {
                    put(MAGIC_0)
                    put(MAGIC_1)
                    put(frameVersion)
                    put(appScope.code)
                    putInt(setId)
                    put(threshold.toByte())
                    put(totalShares.toByte())
                    put(share.index.toByte())
                    put(share.data)
                }.array()

                val fullFrame = try {
                    val crc = NfcShamirInternal.computeCrc32(frameWithoutCrc)
                    ByteBuffer.allocate(frameWithoutCrc.size + CRC_SIZE).apply {
                        put(frameWithoutCrc)
                        putInt(crc)
                    }.array()
                } finally {
                    Arrays.fill(frameWithoutCrc, 0.toByte())
                }

                EncodedShareCard(
                    setId = setId,
                    appScope = appScope,
                    threshold = threshold,
                    totalShares = totalShares,
                    shareIndex = share.index,
                    payloadBytes = fullFrame,
                    frameVersion = frameVersion
                )
            }
        } finally {
            Arrays.fill(keyBytes, 0.toByte())
            innerPayload?.let { Arrays.fill(it, 0.toByte()) }
            shares?.forEach { it.wipe() }
        }
    }

    private fun buildPassphraseInner(
        keyBytes: ByteArray,
        appScope: AppScope,
        setId: Int,
        threshold: Int,
        totalShares: Int,
        passphraseChars: CharArray,
        argon2Iterations: Int,
        argon2MemoryKb: Int,
        argon2Parallelism: Int,
        frameVersion: Byte
    ): ByteArray {
        val cleanPass = CharUtils.trimChars(passphraseChars)
        return try {
            if (threshold == 1 && cleanPass.isEmpty()) {
                throw IllegalArgumentException("单卡备份必须设置恢复口令，严禁明文裸写同步密钥")
            }
            require(cleanPass.size >= MIN_PASSPHRASE_LENGTH) {
                "NFC 卡片恢复口令至少需要 $MIN_PASSPHRASE_LENGTH 位"
            }
            val salt = Argon2Kdf.generateSalt()
            val derivedKey = Argon2Kdf.deriveKey(
                passwordChars = cleanPass,
                salt = salt,
                iterations = argon2Iterations,
                memoryKb = argon2MemoryKb,
                parallelism = argon2Parallelism
            )
            val aeadBytes = derivedKey.use { dk ->
                if (frameVersion == FRAME_VERSION_V2) {
                    AeadCipher.encryptV2(
                        keyBytes,
                        dk,
                        NfcShamirInternal.buildAadV2(appScope, setId, threshold, totalShares)
                    )
                } else {
                    AeadCipher.encrypt(keyBytes, dk, NfcShamirInternal.buildAadV1(appScope))
                }
            }
            ByteBuffer.allocate(1 + salt.size + aeadBytes.size).apply {
                put(NfcShamirInternal.INNER_MODE_PASSPHRASE)
                put(salt)
                put(aeadBytes)
            }.array()
        } finally {
            Arrays.fill(cleanPass, '\u0000')
        }
    }

    fun parseShareFrame(frameBytes: ByteArray): Result<ParsedShareHeader> {
        return try {
            if (frameBytes.size < HEADER_SIZE + 8 + CRC_SIZE) {
                return Result.failure(IllegalArgumentException("卡片数据长度异常，非有效的 ZeroTrust 密钥分片卡"))
            }
            if (frameBytes[0] != MAGIC_0 || frameBytes[1] != MAGIC_1) {
                return Result.failure(IllegalArgumentException("该卡片不是 ZeroTrust 密钥分片卡 (Magic 不匹配)"))
            }
            val version = frameBytes[2]
            if (version != FRAME_VERSION_V1 && version != FRAME_VERSION_V2) {
                return Result.failure(IllegalArgumentException("不支持的密钥分片协议版本: $version"))
            }

            val bodyLen = frameBytes.size - CRC_SIZE
            val expectedCrc = ByteBuffer.wrap(frameBytes, bodyLen, CRC_SIZE).int
            val actualCrc = NfcShamirInternal.computeCrc32(frameBytes, 0, bodyLen)
            if (expectedCrc != actualCrc) {
                return Result.failure(SecurityException("卡片 CRC32 完整性校验失败（数据可能损坏或写入未完整）"))
            }

            val buf = ByteBuffer.wrap(frameBytes, 3, bodyLen - 3)
            val appScope = AppScope.fromCode(buf.get())
            val setId = buf.int
            val threshold = buf.get().toInt() and 0xFF
            val totalShares = buf.get().toInt() and 0xFF
            val shareIndex = buf.get().toInt() and 0xFF

            if (threshold !in 1..8 || totalShares !in threshold..8 || shareIndex !in 1..totalShares) {
                return Result.failure(IllegalArgumentException("分片门限参数非法 ($shareIndex / $totalShares, k=$threshold)"))
            }

            val shareData = ByteArray(buf.remaining())
            buf.get(shareData)

            Result.success(
                ParsedShareHeader(
                    setId = setId,
                    appScope = appScope,
                    threshold = threshold,
                    totalShares = totalShares,
                    shareIndex = shareIndex,
                    shareData = shareData,
                    frameVersion = version
                )
            )
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    fun reconstructSyncKey(
        collectedShares: List<ParsedShareHeader>,
        expectedScope: AppScope,
        passphraseChars: CharArray? = null,
        argon2Iterations: Int = 3,
        argon2MemoryKb: Int = 65536,
        argon2Parallelism: Int = 4
    ): ReconstructResult = NfcShamirInternal.reconstructSyncKey(
        collectedShares = collectedShares,
        expectedScope = expectedScope,
        passphraseChars = passphraseChars,
        argon2Iterations = argon2Iterations,
        argon2MemoryKb = argon2MemoryKb,
        argon2Parallelism = argon2Parallelism
    )

    internal fun buildAadV2(
        appScope: AppScope,
        setId: Int,
        threshold: Int,
        totalShares: Int
    ): ByteArray = NfcShamirInternal.buildAadV2(appScope, setId, threshold, totalShares)
}
