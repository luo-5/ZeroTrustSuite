package net.zerotrust.crypto

import java.io.File
import java.io.FileNotFoundException
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.util.Base64

/**
 * 金库文件损坏或硬件密钥失效异常（携带已自动隔离备份的损坏文件引用，防止静默覆盖丢数据）
 */
class VaultCorruptException(
    message: String,
    val backupFile: File? = null,
    cause: Throwable? = null
) : SecurityException(message, cause)

/**
 * 统一的 Android Keystore 硬件封装二进制帧存储引擎
 * - V1 二进制帧格式（与历史 v1/v2 金库 100% 兼容）: [4B Big-Endian IV长度][IV][AES-GCM 密文+Tag]
 * - V2 认证帧格式（强制绑定非空 purposeAad）: [4B Magic "ZTK\x02"][1B ivLen (12..32)][IV][AES-GCM 密文+Tag]
 */
object KeystoreBlobStore {
    private const val MIN_IV_BYTES = 12
    private const val MAX_IV_BYTES = 32
    private const val GCM_TAG_BYTES = 16

    private const val V2_MAGIC_0: Byte = 0x5A // 'Z'
    private const val V2_MAGIC_1: Byte = 0x54 // 'T'
    private const val V2_MAGIC_2: Byte = 0x4B // 'K'
    private const val V2_MAGIC_3: Byte = 0x02 // V2
    private const val V2_HEADER_BYTES = 5     // 4B magic + 1B ivLen

    // -------------------- V1 帧格式（Wave 0 Golden Vectors 100% 兼容） --------------------

    fun packFrame(iv: ByteArray, ciphertext: ByteArray): ByteArray {
        require(iv.size in MIN_IV_BYTES..MAX_IV_BYTES) {
            "Invalid GCM IV length: ${iv.size}"
        }
        val buffer = ByteBuffer.allocate(4 + iv.size + ciphertext.size)
        buffer.putInt(iv.size)
        buffer.put(iv)
        buffer.put(ciphertext)
        return buffer.array()
    }

    fun unpackFrame(rawBytes: ByteArray): Pair<ByteArray, ByteArray> {
        if (rawBytes.size < 4 + MIN_IV_BYTES + GCM_TAG_BYTES) {
            throw SecurityException("Encrypted frame too short (${rawBytes.size} bytes)")
        }
        val buffer = ByteBuffer.wrap(rawBytes)
        val ivLen = buffer.int
        if (ivLen !in MIN_IV_BYTES..MAX_IV_BYTES || buffer.remaining() < ivLen + GCM_TAG_BYTES) {
            throw SecurityException("Corrupt encrypted frame header (ivLen=$ivLen, remaining=${buffer.remaining()})")
        }
        val iv = ByteArray(ivLen)
        buffer.get(iv)
        val cipher = ByteArray(buffer.remaining())
        buffer.get(cipher)
        return Pair(iv, cipher)
    }

    fun encryptToBytes(keyStoreManager: HardwareKeyStoreManager, plainBytes: ByteArray): ByteArray {
        val (iv, cipher) = keyStoreManager.encryptWithHardwareKey(plainBytes)
        return packFrame(iv, cipher)
    }

    fun decryptFromBytes(keyStoreManager: HardwareKeyStoreManager, framedBytes: ByteArray): ByteArray {
        val (iv, cipher) = unpackFrame(framedBytes)
        return keyStoreManager.decryptWithHardwareKey(iv, cipher)
    }

    fun encryptToBase64(keyStoreManager: HardwareKeyStoreManager, plainBytes: ByteArray): String {
        return Base64.getEncoder().encodeToString(encryptToBytes(keyStoreManager, plainBytes))
    }

    fun decryptFromBase64(keyStoreManager: HardwareKeyStoreManager, base64Text: String): ByteArray {
        val raw = Base64.getMimeDecoder().decode(base64Text.trim())
        return decryptFromBytes(keyStoreManager, raw)
    }

    // -------------------- V2 强认证帧格式 ("ZTK\x02" + 强制 purposeAad) --------------------

    fun isV2Frame(rawBytes: ByteArray): Boolean {
        return rawBytes.size >= 4 &&
            rawBytes[0] == V2_MAGIC_0 &&
            rawBytes[1] == V2_MAGIC_1 &&
            rawBytes[2] == V2_MAGIC_2 &&
            rawBytes[3] == V2_MAGIC_3
    }

    fun packFrameV2(iv: ByteArray, ciphertext: ByteArray): ByteArray {
        require(iv.size in MIN_IV_BYTES..MAX_IV_BYTES) {
            "Invalid GCM IV length for V2 frame: ${iv.size}"
        }
        val buffer = ByteBuffer.allocate(V2_HEADER_BYTES + iv.size + ciphertext.size)
        buffer.put(V2_MAGIC_0)
        buffer.put(V2_MAGIC_1)
        buffer.put(V2_MAGIC_2)
        buffer.put(V2_MAGIC_3)
        buffer.put(iv.size.toByte())
        buffer.put(iv)
        buffer.put(ciphertext)
        return buffer.array()
    }

    fun unpackFrameV2(rawBytes: ByteArray): Pair<ByteArray, ByteArray> {
        if (!isV2Frame(rawBytes)) {
            throw SecurityException("Invalid V2 encrypted frame magic")
        }
        if (rawBytes.size < V2_HEADER_BYTES + MIN_IV_BYTES + GCM_TAG_BYTES) {
            throw SecurityException("V2 encrypted frame too short (${rawBytes.size} bytes)")
        }
        val ivLen = rawBytes[4].toInt() and 0xFF
        val remaining = rawBytes.size - V2_HEADER_BYTES
        if (ivLen !in MIN_IV_BYTES..MAX_IV_BYTES || remaining < ivLen + GCM_TAG_BYTES) {
            throw SecurityException("Corrupt V2 encrypted frame header (ivLen=$ivLen, remaining=$remaining)")
        }
        val iv = rawBytes.copyOfRange(V2_HEADER_BYTES, V2_HEADER_BYTES + ivLen)
        val cipher = rawBytes.copyOfRange(V2_HEADER_BYTES + ivLen, rawBytes.size)
        return Pair(iv, cipher)
    }

    fun encryptToBytesV2(
        keyStoreManager: HardwareKeyStoreManager,
        plainBytes: ByteArray,
        purposeAad: ByteArray
    ): ByteArray {
        require(purposeAad.isNotEmpty()) { "KeystoreBlobStore V2 requires non-empty purposeAad" }
        val (iv, cipher) = keyStoreManager.encryptWithHardwareKey(plainBytes, purposeAad)
        return packFrameV2(iv, cipher)
    }

    fun decryptFromBytesV2(
        keyStoreManager: HardwareKeyStoreManager,
        framedBytes: ByteArray,
        purposeAad: ByteArray
    ): ByteArray {
        require(purposeAad.isNotEmpty()) { "KeystoreBlobStore V2 requires non-empty purposeAad" }
        val (iv, cipher) = unpackFrameV2(framedBytes)
        return keyStoreManager.decryptWithHardwareKey(iv, cipher, purposeAad)
    }

    fun encryptToBase64V2(
        keyStoreManager: HardwareKeyStoreManager,
        plainBytes: ByteArray,
        purposeAad: ByteArray
    ): String {
        return Base64.getEncoder().encodeToString(encryptToBytesV2(keyStoreManager, plainBytes, purposeAad))
    }

    /**
     * 解密 Base64 硬件帧：自动识别 V2 帧或在允许时回退读取历史 V1 帧。
     * 返回 Pair(plainBytes, wasMigratedFromV1)；若已完成 V2 迁移且 allowLegacyV1Fallback=false，
     * 拒绝降级为 V1 帧。绝不删除任何历史 V1 Keystore 密钥。
     */
    fun decryptFromBase64Migrating(
        v2Manager: HardwareKeyStoreManager,
        legacyV1Manager: HardwareKeyStoreManager,
        base64Text: String,
        purposeAad: ByteArray,
        allowLegacyV1Fallback: Boolean = true
    ): Pair<ByteArray, Boolean> {
        require(purposeAad.isNotEmpty()) { "KeystoreBlobStore V2 requires non-empty purposeAad" }
        val raw = Base64.getMimeDecoder().decode(base64Text.trim())
        return if (isV2Frame(raw)) {
            decryptFromBytesV2(v2Manager, raw, purposeAad) to false
        } else {
            if (!allowLegacyV1Fallback) {
                throw SecurityException("Legacy V1 hardware blob rejected after V2 migration")
            }
            decryptFromBytes(legacyV1Manager, raw) to true
        }
    }

    // -------------------- 原子文件读写与平滑迁移 --------------------

    /**
     * 原子写入 V1 硬件加密文件（先写 .tmp 并刷盘 sync，再原子重命名覆盖目标文件）
     */
    fun writeAtomicEncryptedFile(
        targetFile: File,
        keyStoreManager: HardwareKeyStoreManager,
        plainBytes: ByteArray
    ) {
        val framed = encryptToBytes(keyStoreManager, plainBytes)
        writeAtomicRawBytes(targetFile, framed)
    }

    private const val MIGRATED_TO_V2_SUFFIX = ".migrated_to_v2"

    fun migratedMarkerFileFor(targetFile: File): File =
        File(targetFile.parentFile, "${targetFile.name}$MIGRATED_TO_V2_SUFFIX")

    fun isMigratedToV2(targetFile: File): Boolean = migratedMarkerFileFor(targetFile).exists()

    fun markMigratedToV2(targetFile: File) {
        try {
            val marker = migratedMarkerFileFor(targetFile)
            marker.parentFile?.mkdirs()
            if (!marker.exists()) {
                marker.createNewFile()
            }
        } catch (_: Exception) {
        }
    }

    /**
     * 原子写入 V2 强认证硬件加密文件（绑定 purposeAad），并持久化 migrated_to_v2 标记阻断后续 V1 降级替换
     */
    fun writeAtomicEncryptedFileV2(
        targetFile: File,
        keyStoreManager: HardwareKeyStoreManager,
        plainBytes: ByteArray,
        purposeAad: ByteArray
    ) {
        val framed = encryptToBytesV2(keyStoreManager, plainBytes, purposeAad)
        writeAtomicRawBytes(targetFile, framed)
        markMigratedToV2(targetFile)
    }

    fun writeAtomicRawBytes(targetFile: File, bytes: ByteArray) {
        val parentDir = targetFile.parentFile
        parentDir?.mkdirs()
        val rawPrefix = ".${targetFile.name}."
        val safePrefix = if (rawPrefix.length >= 3) rawPrefix else ".zt."
        val tempFile = File.createTempFile(safePrefix, ".tmp", parentDir)
        var renamed = false
        try {
            FileOutputStream(tempFile).use { fos ->
                fos.write(bytes)
                try {
                    fos.fd.sync()
                } catch (_: Exception) {
                }
            }
            if (tempFile.renameTo(targetFile)) {
                renamed = true
            } else {
                targetFile.writeBytes(bytes)
            }
        } finally {
            if (!renamed && tempFile.exists()) {
                tempFile.delete()
            }
        }
    }

    /**
     * 读取并硬件解密 V1 文件；若文件损坏或 Keystore 解密失败，自动隔离备份原文件并抛出 VaultCorruptException
     */
    internal fun throwReadFailure(file: File, error: Exception): Nothing {
        if (error is VaultCorruptException) throw error
        if (isKeyAccessFailure(error)) {
            throw SecurityException("设备或硬件密钥暂不可用，请重新认证或使用恢复入口", error)
        }
        val backup = isolateCorruptFile(file)
        throw VaultCorruptException("本地加密文件解密失败，已保护原文件", backup, error)
    }

    fun isKeyAccessFailure(error: Throwable): Boolean {
        var cause: Throwable? = error
        repeat(16) {
            val current = cause ?: return false
            if (current is VaultCorruptException) return false
            if (current is SecurityException || current is java.security.UnrecoverableKeyException ||
                current is android.security.keystore.UserNotAuthenticatedException ||
                current is android.security.keystore.KeyPermanentlyInvalidatedException ||
                current.message.orEmpty().contains("not authenticated", ignoreCase = true)
            ) return true
            cause = current.cause
        }
        return false
    }

    fun readEncryptedFileOrThrow(
        targetFile: File,
        keyStoreManager: HardwareKeyStoreManager
    ): ByteArray {
        if (!targetFile.exists()) {
            throw FileNotFoundException("Vault file does not exist: ${targetFile.name}")
        }
        val raw = targetFile.readBytes()
        return try {
            decryptFromBytes(keyStoreManager, raw)
        } catch (e: Exception) {
            throwReadFailure(targetFile, e)
        }
    }

    /**
     * 平滑迁移读取加密文件：自动识别 V2 帧或回退用 legacyV1Manager 解密历史 V1 帧。
     * 若该文件已存在 migrated_to_v2 标记且 enforceV2IfMigrated=true，则拒绝降级为 V1 帧并隔离备份。
     * 返回 Pair(plainBytes, wasMigratedFromV1)；绝不删除历史 V1 Keystore 密钥。
     */
    fun readEncryptedFileMigrating(
        targetFile: File,
        v2Manager: HardwareKeyStoreManager,
        legacyV1Manager: HardwareKeyStoreManager,
        purposeAad: ByteArray,
        enforceV2IfMigrated: Boolean = true
    ): Pair<ByteArray, Boolean> {
        require(purposeAad.isNotEmpty()) { "KeystoreBlobStore V2 requires non-empty purposeAad" }
        if (!targetFile.exists()) {
            throw FileNotFoundException("Vault file does not exist: ${targetFile.name}")
        }
        val raw = targetFile.readBytes()
        return try {
            if (isV2Frame(raw)) {
                val plain = decryptFromBytesV2(v2Manager, raw, purposeAad)
                markMigratedToV2(targetFile)
                plain to false
            } else {
                if (enforceV2IfMigrated && isMigratedToV2(targetFile)) {
                    throw IllegalArgumentException(
                        "Legacy V1 downgrade blocked: ${targetFile.name} was already migrated to V2"
                    )
                }
                decryptFromBytes(legacyV1Manager, raw) to true
            }
        } catch (e: Exception) {
            throwReadFailure(targetFile, e)
        }
    }

    /**
     * 保护性备份损坏文件（保留原文件不删，额外生成一份 .corrupt.<ts> 防止后续操作意外覆盖）
     */
    fun isolateCorruptFile(targetFile: File): File? {
        return try {
            if (!targetFile.exists() || targetFile.length() == 0L) return null
            val parent = targetFile.parentFile ?: return null
            val existingBackups = parent.listFiles { _, name ->
                name.startsWith("${targetFile.name}.corrupt.")
            }?.sortedByDescending { it.lastModified() }.orEmpty()

            // 若已有完全相同大小的近期损坏快照，直接复用，避免每次刷新无限产生快照
            val latest = existingBackups.firstOrNull()
            if (latest != null && latest.length() == targetFile.length()) {
                return latest
            }

            val backup = File(parent, "${targetFile.name}.corrupt.${System.currentTimeMillis()}")
            targetFile.copyTo(backup, overwrite = true)

            // 最多保留最近 3 份损坏备份
            existingBackups.drop(2).forEach { it.delete() }
            backup
        } catch (_: Exception) {
            null
        }
    }
}
