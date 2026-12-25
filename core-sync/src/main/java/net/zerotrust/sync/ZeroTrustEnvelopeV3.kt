package net.zerotrust.sync

import net.zerotrust.crypto.AeadCipher
import net.zerotrust.crypto.Argon2Kdf
import org.json.JSONObject
import java.io.Closeable
import java.security.MessageDigest
import java.util.Arrays
import java.util.Base64

/**
 * 零信任 V3 认证信封协议 (ZT_ENVELOPE_V3)
 *
 * 核心安全特性：
 * 1. 所有外层元数据字段（magic 版本标识、namespace、KDF 参数、salt、seq、prevHash、timestamp、deviceId）
 *    均以规范化 AAD 字符串强制绑定至 AES-256-GCM V2 (0x02) 认证标签，任何单字节外层篡改都将直接触发 AEAD 验签失败。
 * 2. 严格收紧预认证 Argon2id KDF 上界（<= 128 MiB, t <= 8, p <= 8, m * t <= 524,288），阻断 DoS/OOM 攻击。
 * 3. 严格 Base64、strict JSON 整型与 PEM 装甲边界校验（委托至 EnvelopeV3Parsing）。
 * 4. 支持单调递增序列号 (seq) 与前驱密文哈希链 (prevHash)，配合 RollbackStateStore 抵御重放、回滚与分叉替换攻击。
 */
object ZeroTrustEnvelopeV3 {

    const val MAGIC = "ZT_ENVELOPE_V3"
    const val VERSION = 3
    const val GENESIS_PREV_HASH = "genesis"

    const val KDF_ALG_ARGON2ID = "argon2id"
    const val DEFAULT_MEMORY_KB = 65536
    const val DEFAULT_ITERATIONS = 3
    const val DEFAULT_PARALLELISM = 4

    const val MIN_MEMORY_KB = 1024
    const val MAX_MEMORY_KB = 131072
    const val MIN_ITERATIONS = 1
    const val MAX_ITERATIONS = 8
    const val MIN_PARALLELISM = 1
    const val MAX_PARALLELISM = 8
    const val MAX_WORK_FACTOR = 524_288L
    const val MIN_SALT_BYTES = 16
    const val MAX_SALT_BYTES = 64
    const val MAX_DEVICE_ID_LENGTH = 128

    const val ARMOR_HEADER = "-----BEGIN ZEROTRUST ENCRYPTED BACKUP-----"
    const val ARMOR_FOOTER = "-----END ZEROTRUST ENCRYPTED BACKUP-----"

    data class KdfParams(
        val alg: String = KDF_ALG_ARGON2ID,
        val memoryKb: Int = DEFAULT_MEMORY_KB,
        val iterations: Int = DEFAULT_ITERATIONS,
        val parallelism: Int = DEFAULT_PARALLELISM
    ) {
        fun validate() {
            if (alg != KDF_ALG_ARGON2ID) {
                throw SecurityException("Unsupported KDF algorithm: $alg")
            }
            if (memoryKb !in MIN_MEMORY_KB..MAX_MEMORY_KB) {
                throw SecurityException("KDF memoryKb out of safe bounds ($MIN_MEMORY_KB..$MAX_MEMORY_KB): $memoryKb")
            }
            if (iterations !in MIN_ITERATIONS..MAX_ITERATIONS) {
                throw SecurityException("KDF iterations out of safe bounds ($MIN_ITERATIONS..$MAX_ITERATIONS): $iterations")
            }
            if (parallelism !in MIN_PARALLELISM..MAX_PARALLELISM) {
                throw SecurityException("KDF parallelism out of safe bounds ($MIN_PARALLELISM..$MAX_PARALLELISM): $parallelism")
            }
            val workFactor = memoryKb.toLong() * iterations.toLong()
            if (workFactor > MAX_WORK_FACTOR) {
                throw SecurityException(
                    "KDF combined work factor (m * t = $workFactor) exceeds safe cap ($MAX_WORK_FACTOR)"
                )
            }
        }
    }

    data class EnvelopeMetadata(
        val namespace: SyncNamespace,
        val seq: Long,
        val prevHash: String,
        val timestamp: Long,
        val deviceId: String,
        val kdf: KdfParams,
        val saltB64: String,
        val cipherSha256Hex: String
    )

    class OpenedEnvelopeV3(
        val plainBytes: ByteArray,
        val namespace: SyncNamespace,
        val seq: Long,
        val prevHash: String,
        val cipherSha256Hex: String,
        val timestamp: Long,
        val deviceId: String
    ) : Closeable {
        fun wipe() {
            Arrays.fill(plainBytes, 0.toByte())
        }

        override fun close() {
            wipe()
        }
    }

    /**
     * 构建 V3 规范化 AAD，严格绑定全部外层信封字段。
     */
    fun buildCanonicalAad(
        namespace: String,
        kdf: KdfParams,
        saltB64: String,
        seq: Long,
        prevHash: String,
        timestamp: Long,
        deviceId: String
    ): ByteArray {
        val canonical =
            "ZT_ENV_V3|$namespace|alg=${kdf.alg},m=${kdf.memoryKb},t=${kdf.iterations},p=${kdf.parallelism}|$saltB64|$seq|$prevHash|$timestamp|$deviceId"
        return canonical.toByteArray(Charsets.UTF_8)
    }

    /**
     * 将明文字节封装为 V3 认证 JSON 信封。
     */
    fun seal(
        plainBytes: ByteArray,
        syncKeyChars: CharArray,
        namespace: SyncNamespace,
        seq: Long = 1L,
        prevHash: String = GENESIS_PREV_HASH,
        timestamp: Long = System.currentTimeMillis(),
        deviceId: String = "Unknown",
        kdfParams: KdfParams = KdfParams(),
        prettyPrint: Boolean = false
    ): String {
        require(syncKeyChars.isNotEmpty()) { "Sync key must not be empty" }
        require(seq >= 0L) { "Sequence number must be non-negative: $seq" }
        require(timestamp >= 0L) { "Timestamp must be non-negative: $timestamp" }
        EnvelopeV3Parsing.validateDeviceId(deviceId)
        val normalizedPrevHash = EnvelopeV3Parsing.validateAndNormalizePrevHash(prevHash)
        kdfParams.validate()

        val salt = Argon2Kdf.generateSalt(Argon2Kdf.DEFAULT_SALT_LENGTH)
        val saltB64 = Base64.getEncoder().encodeToString(salt)
        val aad = buildCanonicalAad(
            namespace = namespace.wireValue,
            kdf = kdfParams,
            saltB64 = saltB64,
            seq = seq,
            prevHash = normalizedPrevHash,
            timestamp = timestamp,
            deviceId = deviceId
        )

        val dek = Argon2Kdf.deriveKey(
            passwordChars = syncKeyChars,
            salt = salt,
            iterations = kdfParams.iterations,
            memoryKb = kdfParams.memoryKb,
            parallelism = kdfParams.parallelism
        )
        return try {
            val cipherBytes = AeadCipher.encryptV2(plainBytes, dek, aad)
            val cipherB64 = Base64.getEncoder().encodeToString(cipherBytes)

            val kdfJson = JSONObject().apply {
                put("alg", kdfParams.alg)
                put("m", kdfParams.memoryKb)
                put("t", kdfParams.iterations)
                put("p", kdfParams.parallelism)
            }

            val root = JSONObject().apply {
                put("magic", MAGIC)
                put("version", VERSION)
                put("namespace", namespace.wireValue)
                put("kdf", kdfJson)
                put("salt", saltB64)
                put("seq", seq)
                put("prevHash", normalizedPrevHash)
                put("timestamp", timestamp)
                put("deviceId", deviceId)
                put("ciphertext", cipherB64)
            }
            if (prettyPrint) root.toString(2) else root.toString()
        } finally {
            dek.close()
        }
    }

    /**
     * 将明文字节封装为 PEM 装甲格式的 V3 离线备份文本。
     */
    fun sealArmored(
        plainBytes: ByteArray,
        syncKeyChars: CharArray,
        namespace: SyncNamespace,
        seq: Long = 1L,
        prevHash: String = GENESIS_PREV_HASH,
        timestamp: Long = System.currentTimeMillis(),
        deviceId: String = "Unknown",
        kdfParams: KdfParams = KdfParams()
    ): String {
        val jsonText = seal(
            plainBytes = plainBytes,
            syncKeyChars = syncKeyChars,
            namespace = namespace,
            seq = seq,
            prevHash = prevHash,
            timestamp = timestamp,
            deviceId = deviceId,
            kdfParams = kdfParams,
            prettyPrint = true
        )
        return buildString {
            appendLine(ARMOR_HEADER)
            appendLine("Format: $MAGIC")
            appendLine("Namespace: ${namespace.wireValue}")
            appendLine("Seq: $seq")
            appendLine("Timestamp: $timestamp")
            appendLine()
            appendLine(jsonText)
            appendLine(ARMOR_FOOTER)
        }
    }

    /**
     * 校验并解密 V3 认证信封（支持原始 JSON 或 PEM 装甲文本）。
     */
    fun open(
        rawJsonOrArmored: String,
        syncKeyChars: CharArray,
        expectedNamespace: SyncNamespace? = null
    ): OpenedEnvelopeV3 {
        require(syncKeyChars.isNotEmpty()) { "Sync key must not be empty" }
        val root = EnvelopeV3Parsing.parseEnvelopeJson(rawJsonOrArmored)
        val parsed = EnvelopeV3Parsing.parseAndValidateEnvelopeParts(root)

        if (expectedNamespace != null && parsed.metadata.namespace != expectedNamespace) {
            throw SecurityException(
                "Namespace mismatch: expected ${expectedNamespace.wireValue}, got ${parsed.metadata.namespace.wireValue}"
            )
        }

        val aad = buildCanonicalAad(
            namespace = parsed.rawNamespace,
            kdf = parsed.metadata.kdf,
            saltB64 = parsed.metadata.saltB64,
            seq = parsed.metadata.seq,
            prevHash = parsed.metadata.prevHash,
            timestamp = parsed.metadata.timestamp,
            deviceId = parsed.metadata.deviceId
        )

        if (parsed.cipherBytes.isEmpty() || parsed.cipherBytes[0] != AeadCipher.CIPHER_VERSION_V2) {
            throw SecurityException("V3 envelope requires AEAD V2 (0x02) ciphertext")
        }

        val dek = Argon2Kdf.deriveKey(
            passwordChars = syncKeyChars,
            salt = parsed.saltBytes,
            iterations = parsed.metadata.kdf.iterations,
            memoryKb = parsed.metadata.kdf.memoryKb,
            parallelism = parsed.metadata.kdf.parallelism
        )
        return try {
            val plainBytes = AeadCipher.decryptV2(parsed.cipherBytes, dek, aad)
            OpenedEnvelopeV3(
                plainBytes = plainBytes,
                namespace = parsed.metadata.namespace,
                seq = parsed.metadata.seq,
                prevHash = parsed.metadata.prevHash,
                cipherSha256Hex = parsed.metadata.cipherSha256Hex,
                timestamp = parsed.metadata.timestamp,
                deviceId = parsed.metadata.deviceId
            )
        } finally {
            dek.close()
        }
    }

    fun isV3Envelope(rawJsonOrArmored: String): Boolean {
        return try {
            val root = EnvelopeV3Parsing.parseEnvelopeJson(rawJsonOrArmored)
            root.opt("magic") == MAGIC && (root.opt("version") as? Number)?.toInt() == VERSION
        } catch (_: Exception) {
            false
        }
    }

    fun extractPlainMetadata(rawJsonOrArmored: String): EnvelopeMetadata {
        val root = EnvelopeV3Parsing.parseEnvelopeJson(rawJsonOrArmored)
        return EnvelopeV3Parsing.parseAndValidateEnvelopeParts(root).metadata
    }

    fun computeCipherSha256Hex(cipherBytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(cipherBytes)
        return digest.joinToString("") { "%02x".format(it) }
    }

    fun computeCipherSha256Hex(ciphertextB64: String): String {
        require(ciphertextB64.isNotEmpty()) { "Ciphertext Base64 must not be empty" }
        val decoded = EnvelopeV3Parsing.decodeStrictBase64(ciphertextB64, "ciphertext")
        return computeCipherSha256Hex(decoded)
    }

    fun extractJsonSubstring(rawJsonOrArmored: String): String =
        EnvelopeV3Parsing.extractJsonSubstring(rawJsonOrArmored)
}
