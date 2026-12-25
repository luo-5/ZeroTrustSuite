package net.zerotrust.sync

import net.zerotrust.crypto.AeadCipher
import net.zerotrust.crypto.Argon2Kdf
import org.json.JSONObject
import java.io.Closeable
import java.security.MessageDigest
import java.util.Arrays
import java.util.Base64

/**
 * 统一多代加密信封解码器（支持 V3 认证信封与全部历史 V1/V2 备份/同步包无缝向下兼容）
 *
 * 支持格式：
 * 1. V3 认证信封 (`ZT_ENVELOPE_V3`, version=3, AEAD 0x02 + 完整外层 AAD 绑定)
 * 2. 身份验证器 V1/V2 备份包 (`magic="ZT_AUTH_ENCRYPTED_BACKUP_V1"`, Argon2id 64MB/3/4, AEAD 0x01 无 AAD，
 *    同时保留旧版 V1 外层 `deletedTombstones`)
 * 3. 安全记事本 V1 同步包/PEM 装甲包 (`payload` + `checksum` SHA-256 校验, Argon2id 64MB/3/4, AEAD 0x01 无 AAD)
 */
object LegacyEnvelopeDecoder {

    private const val LEGACY_AUTH_MAGIC = "ZT_AUTH_ENCRYPTED_BACKUP_V1"

    enum class SourceFormat {
        ENVELOPE_V3,
        AUTH_BACKUP_V1,
        AUTH_BACKUP_V2,
        NOTES_SYNC_PACKET_V1
    }

    class DecodedPayload(
        val plainJsonBytes: ByteArray,
        val sourceFormat: SourceFormat,
        val seq: Long,
        val prevHash: String,
        val cipherHash: String,
        val namespace: SyncNamespace? = null,
        val timestamp: Long = 0L,
        val deviceId: String = "Unknown",
        /**
         * 仅在历史 AUTH_BACKUP_V1 离线包中保留的未认证外层 deletedTombstones（用于向后兼容旧版 V1 .ztbak 导出）。
         * 注意：对于 AUTH_BACKUP_V2 / ENVELOPE_V3 恒为空集（强制忽略外层未认证删除墓碑）；
         * 对于来自不可信中继的 V1 同步包，调用方必须默认忽略或经用户显式确认，绝不可静默注入删除。
         */
        val legacyOuterTombstones: Set<String> = emptySet(),
        val untrustedOuterTombstones: Set<String> = legacyOuterTombstones,
        val isOuterTombstonesAuthenticated: Boolean = false
    ) : Closeable {
        fun wipe() {
            Arrays.fill(plainJsonBytes, 0.toByte())
        }

        override fun close() {
            wipe()
        }
    }

    /**
     * 自动识别并解密 V3、Auth V1/V2 或 Notes V1（支持原始 JSON 及 PEM 装甲文本）。
     */
    fun decode(
        rawJsonOrArmored: String,
        syncKeyChars: CharArray,
        expectedNamespace: SyncNamespace? = null
    ): DecodedPayload {
        require(syncKeyChars.isNotEmpty()) { "Sync key must not be empty" }
        val jsonStr = ZeroTrustEnvelopeV3.extractJsonSubstring(rawJsonOrArmored)
        val root = try {
            JSONObject(jsonStr)
        } catch (e: Exception) {
            throw IllegalArgumentException("Invalid JSON envelope", e)
        }

        val magic = root.optString("magic", "")
        return when {
            magic == ZeroTrustEnvelopeV3.MAGIC -> {
                val opened = ZeroTrustEnvelopeV3.open(
                    rawJsonOrArmored = jsonStr,
                    syncKeyChars = syncKeyChars,
                    expectedNamespace = expectedNamespace
                )
                DecodedPayload(
                    plainJsonBytes = opened.plainBytes,
                    sourceFormat = SourceFormat.ENVELOPE_V3,
                    seq = opened.seq,
                    prevHash = opened.prevHash,
                    cipherHash = opened.cipherSha256Hex,
                    namespace = opened.namespace,
                    timestamp = opened.timestamp,
                    deviceId = opened.deviceId
                )
            }
            magic == LEGACY_AUTH_MAGIC -> {
                if (expectedNamespace != null && expectedNamespace != SyncNamespace.AUTHENTICATOR) {
                    throw SecurityException(
                        "Legacy Auth backup cannot be decoded under namespace ${expectedNamespace.wireValue}"
                    )
                }
                decodeLegacyAuthBackup(root, syncKeyChars)
            }
            root.has("payload") && root.has("checksum") -> {
                if (expectedNamespace != null && expectedNamespace != SyncNamespace.SECURE_NOTES) {
                    throw SecurityException(
                        "Legacy Notes SyncPacket cannot be decoded under namespace ${expectedNamespace.wireValue}"
                    )
                }
                decodeLegacyNotesSyncPacket(root, syncKeyChars)
            }
            else -> throw SecurityException("Unsupported or unrecognized backup envelope format")
        }
    }

    private fun decodeLegacyAuthBackup(root: JSONObject, syncKeyChars: CharArray): DecodedPayload {
        val version = root.optInt("version", 1)
        if (version != 1 && version != 2) {
            throw SecurityException("Unsupported legacy Auth backup version: $version")
        }

        val salt = try {
            Base64.getMimeDecoder().decode(root.getString("salt").trim())
        } catch (e: Exception) {
            throw SecurityException("Malformed salt in legacy Auth backup", e)
        }
        if (salt.size !in ZeroTrustEnvelopeV3.MIN_SALT_BYTES..ZeroTrustEnvelopeV3.MAX_SALT_BYTES) {
            throw SecurityException("Salt length out of safe bounds in legacy Auth backup: ${salt.size}")
        }

        val ciphertext = try {
            Base64.getMimeDecoder().decode(root.getString("ciphertext").trim())
        } catch (e: Exception) {
            throw SecurityException("Malformed ciphertext in legacy Auth backup", e)
        }

        val dek = Argon2Kdf.deriveKey(syncKeyChars, salt)
        return try {
            val plainBytes = AeadCipher.decrypt(ciphertext, dek)
            val trimmedStart = firstNonWhitespaceByte(plainBytes)
            val detectedFormat = if (version == 1 || trimmedStart == '['.code.toByte()) {
                SourceFormat.AUTH_BACKUP_V1
            } else {
                SourceFormat.AUTH_BACKUP_V2
            }
            // 安全加固 [P1]：AUTH_BACKUP_V2 已有内层 AEAD 认证的 deletedTombstones，彻底忽略未认证的外层字段；
            // 仅对历史 AUTH_BACKUP_V1 提取外层字段并明确标记为未认证（untrustedOuterTombstones）。
            val untrustedV1OuterTombstones = if (detectedFormat == SourceFormat.AUTH_BACKUP_V1) {
                val parsed = mutableSetOf<String>()
                val outerTombstonesArr = root.optJSONArray("deletedTombstones")
                if (outerTombstonesArr != null) {
                    for (i in 0 until outerTombstonesArr.length()) {
                        val item = outerTombstonesArr.optString(i)
                        if (item.isNotBlank()) parsed.add(item)
                    }
                }
                parsed.toSet()
            } else {
                emptySet()
            }
            DecodedPayload(
                plainJsonBytes = plainBytes,
                sourceFormat = detectedFormat,
                seq = 0L,
                prevHash = ZeroTrustEnvelopeV3.GENESIS_PREV_HASH,
                cipherHash = ZeroTrustEnvelopeV3.computeCipherSha256Hex(ciphertext),
                namespace = SyncNamespace.AUTHENTICATOR,
                timestamp = root.optLong("timestamp", 0L),
                deviceId = "Legacy-Auth",
                legacyOuterTombstones = untrustedV1OuterTombstones,
                untrustedOuterTombstones = untrustedV1OuterTombstones,
                isOuterTombstonesAuthenticated = false
            )
        } finally {
            dek.close()
        }
    }

    private fun decodeLegacyNotesSyncPacket(root: JSONObject, syncKeyChars: CharArray): DecodedPayload {
        val payloadB64 = root.getString("payload")
        val expectedChecksum = root.getString("checksum").trim().lowercase()

        val computedChecksum = sha256Hex(payloadB64.toByteArray(Charsets.UTF_8))
        if (!MessageDigest.isEqual(
                computedChecksum.toByteArray(Charsets.UTF_8),
                expectedChecksum.toByteArray(Charsets.UTF_8)
            )
        ) {
            throw SecurityException("同步包哈希校验失败，密文可能在传输中被篡改")
        }

        val containerBytes = try {
            Base64.getMimeDecoder().decode(payloadB64.trim())
        } catch (e: Exception) {
            throw SecurityException("Malformed Base64 payload in legacy Notes SyncPacket", e)
        }
        val container = try {
            JSONObject(String(containerBytes, Charsets.UTF_8))
        } catch (e: Exception) {
            throw SecurityException("Malformed container JSON in legacy Notes SyncPacket", e)
        }

        val salt = try {
            Base64.getMimeDecoder().decode(container.getString("salt").trim())
        } catch (e: Exception) {
            throw SecurityException("Malformed salt in legacy Notes SyncPacket", e)
        }
        if (salt.size !in ZeroTrustEnvelopeV3.MIN_SALT_BYTES..ZeroTrustEnvelopeV3.MAX_SALT_BYTES) {
            throw SecurityException("Salt length out of safe bounds in legacy Notes SyncPacket: ${salt.size}")
        }

        val cipherBytes = try {
            Base64.getMimeDecoder().decode(container.getString("cipher").trim())
        } catch (e: Exception) {
            throw SecurityException("Malformed cipher in legacy Notes SyncPacket", e)
        }

        val dek = Argon2Kdf.deriveKey(syncKeyChars, salt)
        return try {
            val plainBytes = AeadCipher.decrypt(cipherBytes, dek)
            DecodedPayload(
                plainJsonBytes = plainBytes,
                sourceFormat = SourceFormat.NOTES_SYNC_PACKET_V1,
                seq = 0L,
                prevHash = ZeroTrustEnvelopeV3.GENESIS_PREV_HASH,
                cipherHash = ZeroTrustEnvelopeV3.computeCipherSha256Hex(cipherBytes),
                namespace = SyncNamespace.SECURE_NOTES,
                timestamp = root.optLong("timestamp", 0L),
                deviceId = root.optString("deviceId", "Unknown")
            )
        } finally {
            dek.close()
        }
    }

    private fun firstNonWhitespaceByte(bytes: ByteArray): Byte {
        for (b in bytes) {
            if ((b.toInt() and 0xFF) > ' '.code) return b
        }
        return 0
    }

    private fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }
}
