package net.zerotrust.sync

import android.content.Context
import java.util.Base64
import java.util.UUID
import net.zerotrust.crypto.CharUtils
import net.zerotrust.crypto.HardwareKeyStoreManager
import net.zerotrust.crypto.KeystoreBlobStore
import net.zerotrust.crypto.SecureBytes
import org.json.JSONArray
import org.json.JSONObject

data class RelayProfile(val id: String, val label: String, val baseUrl: String, val hasAdmissionKey: Boolean)

data class RelayProfiles(val activeId: String, val entries: List<RelayProfile>) {
    val active: RelayProfile get() = entries.single { it.id == activeId }
}

class RelayConnection(val baseUrl: String, val admissionKey: CharArray?) : AutoCloseable {
    override fun close() { admissionKey?.fill('\u0000') }
}

/** One atomic record owns the selector, endpoints and encrypted credentials. No plaintext key cache. */
class RelayProfileStore internal constructor(
    val namespace: SyncNamespace,
    private val legacyUrl: String,
    private val legacyHasKey: () -> Boolean,
    private val legacyKey: () -> CharArray?,
    private val load: () -> String?,
    private val replace: (String) -> Boolean,
    private val encrypt: (ByteArray, ByteArray) -> ByteArray,
    private val decrypt: (ByteArray, ByteArray) -> ByteArray
) {
    private data class Entry(val profile: RelayProfile, val encrypted: String? = null)
    private data class State(val activeId: String, val entries: List<Entry>) {
        fun summary() = RelayProfiles(activeId, entries.map { it.profile })
        fun find(id: String) = entries.single { it.profile.id == id }
    }

    fun profiles(): RelayProfiles = synchronized(lock) { read().summary() }

    fun displayProfile(): RelayProfile? = runCatching { profiles().active }.getOrNull()

    fun activeConnection(): RelayConnection = synchronized(lock) {
        val state = read()
        val entry = state.find(state.activeId)
        RelayApiClient.validateEndpointSecurity(entry.profile.baseUrl)
        RelayConnection(entry.profile.baseUrl, openKey(entry))
    }

    /** Never send a stored key to a URL the user has just typed. */
    suspend fun probe(url: String, currentId: String?, typedKey: CharArray?): RelayProbeResult {
        val key = synchronized(lock) {
            val entry = currentId?.let { read().find(it) }
            when {
                typedKey != null && typedKey.isNotEmpty() -> typedKey.clone()
                entry != null && entry.profile.baseUrl == url.trim().trimEnd('/') -> openKey(entry)
                else -> null
            }
        }
        return try {
            RelayApiClient.probeEndpoint(url, namespace, key)
        } finally {
            key?.fill('\u0000')
        }
    }

    /** A changed address never inherits a credential from the old address. */
    fun save(
        id: String?,
        label: String,
        baseUrl: String,
        key: CharArray? = null,
        clearKey: Boolean = false
    ): RelayProfiles = synchronized(lock) {
        val state = read()
        require(!(clearKey && key != null))
        val url = baseUrl.trim().trimEnd('/')
        require(url.length in 1..2048)
        val identity = RollbackStateStore.relayId(namespace, url)
        val name = label.trim()
        require(name.length in 1..32 && name.none(Char::isISOControl))
        require(state.entries.none {
            it.profile.id != id && (it.profile.label.equals(name, ignoreCase = true) ||
                runCatching { RollbackStateStore.relayId(namespace, it.profile.baseUrl) }.getOrNull() == identity)
        }) { "名称或地址已存在" }
        val previous = id?.let(state::find)
        require(previous != null || state.entries.size < MAX_PROFILES)
        val profileId = id ?: UUID.randomUUID().toString()
        val keep = !clearKey && key == null && previous?.profile?.baseUrl == url
        val profile = RelayProfile(profileId, name, url, key != null || (keep && previous?.profile?.hasAdmissionKey == true))
        val encrypted = when {
            key != null -> sealKey(profile, key)
            keep -> previous?.encrypted
            else -> null
        }
        val row = Entry(profile, encrypted)
        val next = if (previous == null) state.entries + row else state.entries.map { if (it == previous) row else it }
        persist(State(state.activeId, next))
    }

    fun activate(id: String): RelayProfiles = synchronized(lock) {
        val state = read()
        val selected = state.find(id)
        RelayApiClient.validateEndpointSecurity(selected.profile.baseUrl)
        // Refuse the switch if the selected key cannot be decrypted on this device.
        val key = openKey(selected)
        try {
            persist(state.copy(activeId = id))
        } finally {
            key?.fill('\u0000')
        }
    }

    fun delete(id: String): RelayProfiles = synchronized(lock) {
        val state = read()
        require(state.activeId != id)
        persist(state.copy(entries = state.entries - state.find(id)))
    }

    private fun read(): State {
        val raw = load() ?: return State(LEGACY_ID, listOf(
            Entry(RelayProfile(LEGACY_ID, "主节点", legacyUrl.trim().trimEnd('/'), legacyHasKey()))
        ))
        val root = JSONObject(raw)
        require(root.getInt("version") == 1)
        val list = root.getJSONArray("profiles")
        require(list.length() in 1..MAX_PROFILES)
        val entries = List(list.length()) { index ->
            val item = list.getJSONObject(index)
            val cipher = if (item.has("cipher")) item.getString("cipher").also { require(it.isNotBlank()) } else null
            Entry(RelayProfile(item.getString("id"), item.getString("label"), item.getString("url"), cipher != null), cipher)
        }
        val active = root.getString("active")
        require(entries.map { it.profile.id }.toSet().size == entries.size && entries.any { it.profile.id == active })
        return State(active, entries)
    }

    private fun persist(state: State): RelayProfiles {
        val rows = JSONArray()
        for (entry in state.entries) {
            val profile = entry.profile
            val item = JSONObject().put("id", profile.id).put("label", profile.label).put("url", profile.baseUrl)
            if (profile.hasAdmissionKey) {
                val cipher = entry.encrypted ?: run {
                    val chars = checkNotNull(openKey(entry))
                    try { sealKey(profile, chars) } finally { chars.fill('\u0000') }
                }
                item.put("cipher", cipher)
            }
            rows.put(item)
        }
        val payload = JSONObject().put("version", 1).put("active", state.activeId).put("profiles", rows)
        check(replace(payload.toString())) { "未能保存节点配置" }
        return state.summary()
    }

    private fun aad(profile: RelayProfile): ByteArray =
        "zt_relay_profile_v1|${namespace.wireValue}|${profile.id}|${profile.baseUrl}".toByteArray()

    private fun sealKey(profile: RelayProfile, input: CharArray): String {
        val clean = CharUtils.trimChars(input)
        return try {
            require(clean.size in 1..4096 && clean.all { it.code in 32..126 })
            SecureBytes.use(CharUtils.charsToUtf8Bytes(clean)) {
                Base64.getEncoder().encodeToString(encrypt(it, aad(profile)))
            }
        } finally {
            clean.fill('\u0000')
        }
    }

    private fun openKey(entry: Entry): CharArray? {
        if (!entry.profile.hasAdmissionKey) return null
        val cipher = entry.encrypted ?: run {
            check(entry.profile.id == LEGACY_ID)
            return checkNotNull(legacyKey()) { "当前设备无法读取已保存的准入密钥" }
        }
        val plain = decrypt(Base64.getDecoder().decode(cipher), aad(entry.profile))
        return SecureBytes.use(plain) {
            check(it.isNotEmpty())
            CharUtils.utf8BytesToChars(it)
        }
    }

    companion object {
        const val MAX_PROFILES = 5
        private const val LEGACY_ID = "primary"
        private const val PREF_KEY = "zt_relay_profiles_v1"
        private const val LEGACY_KEY = "enc_relay_admission_key"
        private val lock = Any()

        fun create(
            context: Context,
            namespace: SyncNamespace,
            prefsName: String,
            keystore: HardwareKeyStoreManager,
            legacyUrl: String,
            legacyHasKey: () -> Boolean,
            legacyKey: () -> CharArray?
        ): RelayProfileStore {
            val prefs = context.applicationContext.getSharedPreferences(prefsName, Context.MODE_PRIVATE)
            return RelayProfileStore(
                namespace, legacyUrl, legacyHasKey, legacyKey,
                load = { prefs.getString(PREF_KEY, null) },
                replace = { json ->
                    val previous = prefs.getString(PREF_KEY, null)
                    val legacy = prefs.getString(LEGACY_KEY, null)
                    val saved = prefs.edit().putString(PREF_KEY, json).remove(LEGACY_KEY).commit()
                    if (!saved) prefs.edit().putString(PREF_KEY, previous).putString(LEGACY_KEY, legacy).apply()
                    saved
                },
                encrypt = { data, aad -> KeystoreBlobStore.encryptToBytesV2(keystore, data, aad) },
                decrypt = { data, aad -> KeystoreBlobStore.decryptFromBytesV2(keystore, data, aad) }
            )
        }
    }
}
