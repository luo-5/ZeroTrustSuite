package net.zerotrust.crypto

import java.io.File
import java.io.FileNotFoundException

/**
 * 统一的高危操作前（云合并 / 覆盖导入 / 大版本恢复）加密快照管理器
 * - 写入统一采用 KeystoreBlobStore V2 认证帧（绑定 purposeAad + 原子落盘）；
 * - 恢复自动兼容 V2 帧与历史 V1 帧，损坏时隔离保护并抛出 VaultCorruptException。
 */
class PreOpSnapshotStore(
    private val snapshotFile: File,
    private val v2KeyStoreManager: HardwareKeyStoreManager,
    private val legacyV1KeyStoreManager: HardwareKeyStoreManager,
    private val purposeAad: ByteArray
) {
    init {
        require(purposeAad.isNotEmpty()) { "PreOpSnapshotStore requires non-empty purposeAad" }
    }

    fun hasSnapshot(): Boolean = snapshotFile.exists() && snapshotFile.length() > 0L

    fun getSnapshotTimestamp(): Long? = if (hasSnapshot()) snapshotFile.lastModified() else null

    fun saveSnapshot(plainBytes: ByteArray): Result<Unit> {
        return try {
            KeystoreBlobStore.writeAtomicEncryptedFileV2(
                targetFile = snapshotFile,
                keyStoreManager = v2KeyStoreManager,
                plainBytes = plainBytes,
                purposeAad = purposeAad
            )
            Result.success(Unit)
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    fun restoreSnapshot(): Result<ByteArray> {
        if (!hasSnapshot()) {
            return Result.failure(FileNotFoundException("未找到可用的操作前加密快照 (${snapshotFile.name})"))
        }
        return try {
            val (plainBytes, _) = KeystoreBlobStore.readEncryptedFileMigrating(
                targetFile = snapshotFile,
                v2Manager = v2KeyStoreManager,
                legacyV1Manager = legacyV1KeyStoreManager,
                purposeAad = purposeAad
            )
            Result.success(plainBytes)
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    fun deleteSnapshot(): Boolean {
        return !snapshotFile.exists() || snapshotFile.delete()
    }
}
