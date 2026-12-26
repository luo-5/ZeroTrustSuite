package net.zerotrust.authenticator

import net.zerotrust.crypto.HardwareKeyStoreManager
import net.zerotrust.crypto.KeystoreBlobStore
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

internal object AccountVaultHelpers {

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

    // Only counters for the same HOTP generator are comparable.
    fun TotpAccount.withCounterFloor(other: TotpAccount): TotpAccount =
        if (otpType == OtpType.HOTP && counter < other.counter &&
            net.zerotrust.authenticator.sync.PullMergePlanner.isSameValue(this, other)
        ) copy(counter = other.counter) else this

    fun deduplicateAccounts(accounts: List<TotpAccount>): List<TotpAccount> {
        val map = LinkedHashMap<String, TotpAccount>()
        for (acc in accounts) {
            val fp = acc.normalizedFingerprint()
            val existing = map[fp]
            if (existing == null) {
                map[fp] = acc
            } else {
                val winner = AccountPolicy.mergeMetadata(existing, acc)
                map[fp] = winner.withCounterFloor(acc).withCounterFloor(existing).copy(isPinned = acc.isPinned || existing.isPinned)
            }
        }
        return map.values.toList()
    }

    fun sortAccounts(accounts: List<TotpAccount>): List<TotpAccount> =
        accounts.sortedWith(compareBy<TotpAccount> { it.isTrashed }.thenByDescending { it.isPinned })
}

internal class KeystoreVaultCipherBackend(
    private val v2Manager: HardwareKeyStoreManager,
    private val legacyV1Manager: HardwareKeyStoreManager
) : AccountStorage.VaultCipherBackend {
    override fun readMigrating(file: File, purposeAad: ByteArray): Pair<ByteArray, Boolean> =
        KeystoreBlobStore.readEncryptedFileMigrating(file, v2Manager, legacyV1Manager, purposeAad)

    override fun writeV2(file: File, plainBytes: ByteArray, purposeAad: ByteArray) {
        KeystoreBlobStore.writeAtomicEncryptedFileV2(file, v2Manager, plainBytes, purposeAad)
        KeystoreBlobStore.markMigratedToV2(file)
    }

    override fun encryptBytesV2(plainBytes: ByteArray, purposeAad: ByteArray): ByteArray =
        KeystoreBlobStore.encryptToBytesV2(v2Manager, plainBytes, purposeAad)

    override fun decryptBytesV2(framedBytes: ByteArray, purposeAad: ByteArray): ByteArray =
        KeystoreBlobStore.decryptFromBytesV2(v2Manager, framedBytes, purposeAad)
}
