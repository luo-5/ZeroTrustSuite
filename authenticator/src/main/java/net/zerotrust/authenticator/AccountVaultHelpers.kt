package net.zerotrust.authenticator

import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.UserNotAuthenticatedException
import net.zerotrust.crypto.HardwareKeyStoreManager
import net.zerotrust.crypto.KeystoreBlobStore
import net.zerotrust.crypto.VaultCorruptException
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileNotFoundException

internal object AccountVaultHelpers {

    fun isAuthOrLockException(t: Throwable): Boolean {
        var cur: Throwable? = t
        var depth = 0
        while (cur != null && depth < 16) {
            if (cur is SecurityException ||
                cur is UserNotAuthenticatedException ||
                cur is KeyPermanentlyInvalidatedException
            ) {
                return true
            }
            cur = cur.cause
            depth++
        }
        return false
    }

    val STRONG_FRAME_MAGIC = byteArrayOf('Z'.code.toByte(), 'T'.code.toByte(), 'S'.code.toByte(), 0x02)

    fun isStrongFrame(raw: ByteArray): Boolean =
        raw.size >= STRONG_FRAME_MAGIC.size &&
            raw[0] == STRONG_FRAME_MAGIC[0] &&
            raw[1] == STRONG_FRAME_MAGIC[1] &&
            raw[2] == STRONG_FRAME_MAGIC[2] &&
            raw[3] == STRONG_FRAME_MAGIC[3]

    fun wrapStrongFrame(encryptedAeadV2: ByteArray): ByteArray {
        val frame = ByteArray(STRONG_FRAME_MAGIC.size + encryptedAeadV2.size)
        System.arraycopy(STRONG_FRAME_MAGIC, 0, frame, 0, STRONG_FRAME_MAGIC.size)
        System.arraycopy(encryptedAeadV2, 0, frame, STRONG_FRAME_MAGIC.size, encryptedAeadV2.size)
        return frame
    }

    fun parseAccountsJsonArray(bytes: ByteArray): List<TotpAccount> {
        val jsonArray = JSONArray(String(bytes, Charsets.UTF_8))
        return List(jsonArray.length()) { idx -> TotpAccount.fromJson(jsonArray.getJSONObject(idx)) }
    }

    fun parseSnapshotPayload(bytes: ByteArray): Pair<List<TotpAccount>, Set<String>?> {
        val text = String(bytes, Charsets.UTF_8).trim()
        if (text.startsWith("{")) {
            val obj = JSONObject(text)
            val arr = obj.optJSONArray("accounts") ?: JSONArray()
            val accounts = List(arr.length()) { idx -> TotpAccount.fromJson(arr.getJSONObject(idx)) }
            val tombArr = obj.optJSONArray("deletedTombstones")
            val tombs: Set<String>? = if (tombArr != null) {
                buildSet<String> {
                    for (i in 0 until tombArr.length()) {
                        val id = tombArr.optString(i)
                        if (id.isNotBlank()) add(id)
                    }
                }
            } else {
                null
            }
            return accounts to tombs
        }
        val arr = JSONArray(text)
        return List(arr.length()) { idx -> TotpAccount.fromJson(arr.getJSONObject(idx)) } to null
    }

    fun serializeSnapshotPayload(accounts: List<TotpAccount>, tombstones: Set<String>): ByteArray {
        val payload = JSONObject().apply {
            put("accounts", JSONArray().apply { accounts.forEach { put(it.toJson()) } })
            put("deletedTombstones", JSONArray().apply { tombstones.forEach { put(it) } })
        }
        return payload.toString().toByteArray(Charsets.UTF_8)
    }

    fun deduplicateAccounts(accounts: List<TotpAccount>): List<TotpAccount> {
        val map = LinkedHashMap<String, TotpAccount>()
        for (acc in accounts) {
            val fp = acc.normalizedFingerprint()
            val existing = map[fp]
            if (existing == null) {
                map[fp] = acc
            } else {
                val winner = if (acc.updatedAt > existing.updatedAt) acc else existing
                map[fp] = winner.copy(isPinned = acc.isPinned || existing.isPinned)
            }
        }
        return map.values.toList()
    }

    fun sortAccounts(accounts: List<TotpAccount>): List<TotpAccount> =
        accounts.sortedWith(compareByDescending<TotpAccount> { it.isPinned })
}

internal class KeystoreVaultCipherBackend(
    private val v2Manager: HardwareKeyStoreManager,
    private val legacyV1Manager: HardwareKeyStoreManager
) : AccountStorage.VaultCipherBackend {
    override fun readMigrating(file: File, purposeAad: ByteArray): Pair<ByteArray, Boolean> {
        require(purposeAad.isNotEmpty()) { "KeystoreBlobStore V2 requires non-empty purposeAad" }
        if (!file.exists()) {
            throw FileNotFoundException("Vault file does not exist: ${file.name}")
        }
        val raw = file.readBytes()
        return try {
            if (KeystoreBlobStore.isV2Frame(raw)) {
                val plain = KeystoreBlobStore.decryptFromBytesV2(v2Manager, raw, purposeAad)
                KeystoreBlobStore.markMigratedToV2(file)
                plain to false
            } else {
                if (KeystoreBlobStore.isMigratedToV2(file)) {
                    val backup = KeystoreBlobStore.isolateCorruptFile(file)
                    throw VaultCorruptException(
                        message = "检测到 V1 加密帧疑似回滚降级: ${file.name}",
                        backupFile = backup
                    )
                }
                KeystoreBlobStore.decryptFromBytes(legacyV1Manager, raw) to true
            }
        } catch (e: VaultCorruptException) {
            throw e
        } catch (e: Exception) {
            if (AccountVaultHelpers.isAuthOrLockException(e)) {
                throw (e as? SecurityException)
                    ?: SecurityException("硬件密钥未认证或设备已锁定，禁止隔离健康金库: ${e.message}", e)
            }
            val backup = KeystoreBlobStore.isolateCorruptFile(file)
            throw VaultCorruptException(
                message = "本地加密文件解密失败，已自动保护性备份原文件 (${backup?.name ?: file.name})",
                backupFile = backup,
                cause = e
            )
        }
    }

    override fun writeV2(file: File, plainBytes: ByteArray, purposeAad: ByteArray) {
        KeystoreBlobStore.writeAtomicEncryptedFileV2(file, v2Manager, plainBytes, purposeAad)
        KeystoreBlobStore.markMigratedToV2(file)
    }

    override fun encryptBytesV2(plainBytes: ByteArray, purposeAad: ByteArray): ByteArray =
        KeystoreBlobStore.encryptToBytesV2(v2Manager, plainBytes, purposeAad)

    override fun decryptBytesV2(framedBytes: ByteArray, purposeAad: ByteArray): ByteArray =
        KeystoreBlobStore.decryptFromBytesV2(v2Manager, framedBytes, purposeAad)
}
