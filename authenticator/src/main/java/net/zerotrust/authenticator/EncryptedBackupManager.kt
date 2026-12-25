package net.zerotrust.authenticator

import net.zerotrust.sync.LegacyEnvelopeDecoder
import net.zerotrust.sync.SyncNamespace
import net.zerotrust.sync.ZeroTrustEnvelopeV3
import org.json.JSONArray
import org.json.JSONObject
import java.util.Arrays

/**
 * 零信任全密文离线备份与云同步加解密引擎 (v3.0)
 * 1. 新导出统一封装为 `ZeroTrustEnvelopeV3`（`SyncNamespace.AUTHENTICATOR`，AES-256-GCM V2 + 完整外层 AAD）。
 * 2. 解密管线通过 `LegacyEnvelopeDecoder` 100% 向下兼容 V1 / V2 `.ztbak` 与 V3 原始 JSON / PEM 装甲格式。
 */
object EncryptedBackupManager {

    data class UnpackedBackup(
        val accounts: List<TotpAccount>,
        val deletedTombstones: Set<String>
    )

    fun serializeInnerSnapshot(
        accounts: List<TotpAccount>,
        deletedTombstones: Set<String> = emptySet()
    ): ByteArray {
        val jsonArray = JSONArray()
        accounts.forEach { jsonArray.put(it.toJson()) }

        val tombstonesArray = JSONArray()
        deletedTombstones.forEach { tombstonesArray.put(it) }

        val innerEnvelope = JSONObject().apply {
            put("accounts", jsonArray)
            put("deletedTombstones", tombstonesArray)
        }
        return innerEnvelope.toString().toByteArray(Charsets.UTF_8)
    }

    fun parseInnerSnapshot(
        plainJsonBytes: ByteArray,
        extraTombstones: Set<String> = emptySet()
    ): UnpackedBackup {
        val decryptedText = String(plainJsonBytes, Charsets.UTF_8).trim()
        val tombstones = extraTombstones.toMutableSet()
        val accountsJsonArray: JSONArray

        if (decryptedText.startsWith("{")) {
            val innerObj = JSONObject(decryptedText)
            accountsJsonArray = innerObj.optJSONArray("accounts") ?: JSONArray()
            val innerTombstones = innerObj.optJSONArray("deletedTombstones")
            if (innerTombstones != null) {
                for (i in 0 until innerTombstones.length()) {
                    val item = innerTombstones.optString(i)
                    if (item.isNotBlank()) tombstones.add(item)
                }
            }
        } else {
            accountsJsonArray = JSONArray(decryptedText)
        }

        val list = ArrayList<TotpAccount>(accountsJsonArray.length())
        for (i in 0 until accountsJsonArray.length()) {
            list.add(TotpAccount.fromJson(accountsJsonArray.getJSONObject(i)))
        }
        return UnpackedBackup(accounts = list, deletedTombstones = tombstones)
    }

    fun exportEncryptedBackup(
        accounts: List<TotpAccount>,
        backupPassword: CharArray,
        deletedTombstones: Set<String> = emptySet(),
        seq: Long = 1L,
        prevHash: String = ZeroTrustEnvelopeV3.GENESIS_PREV_HASH,
        deviceId: String = "ZT-Authenticator",
        kdfParams: ZeroTrustEnvelopeV3.KdfParams = ZeroTrustEnvelopeV3.KdfParams(),
        armored: Boolean = false
    ): String {
        val plainBytes = serializeInnerSnapshot(accounts, deletedTombstones)
        return try {
            if (armored) {
                ZeroTrustEnvelopeV3.sealArmored(
                    plainBytes = plainBytes,
                    syncKeyChars = backupPassword,
                    namespace = SyncNamespace.AUTHENTICATOR,
                    seq = seq,
                    prevHash = prevHash,
                    deviceId = deviceId,
                    kdfParams = kdfParams
                )
            } else {
                ZeroTrustEnvelopeV3.seal(
                    plainBytes = plainBytes,
                    syncKeyChars = backupPassword,
                    namespace = SyncNamespace.AUTHENTICATOR,
                    seq = seq,
                    prevHash = prevHash,
                    deviceId = deviceId,
                    kdfParams = kdfParams,
                    prettyPrint = true
                )
            }
        } finally {
            Arrays.fill(plainBytes, 0.toByte())
        }
    }

    fun decryptFromJson(
        backupJsonString: String,
        backupPassword: CharArray
    ): UnpackedBackup {
        return LegacyEnvelopeDecoder.decode(
            rawJsonOrArmored = backupJsonString,
            syncKeyChars = backupPassword,
            expectedNamespace = SyncNamespace.AUTHENTICATOR
        ).use { decoded ->
            parseInnerSnapshot(
                plainJsonBytes = decoded.plainJsonBytes,
                extraTombstones = decoded.legacyOuterTombstones
            )
        }
    }

    fun importEncryptedBackupWithMetadata(
        backupJsonString: String,
        backupPassword: CharArray
    ): UnpackedBackup = decryptFromJson(backupJsonString, backupPassword)

    fun importEncryptedBackup(
        backupJsonString: String,
        backupPassword: CharArray
    ): List<TotpAccount> = decryptFromJson(backupJsonString, backupPassword).accounts
}
