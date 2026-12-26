package net.zerotrust.sync

import android.content.Context
import java.util.Locale
import java.util.concurrent.ConcurrentHashMap

/**
 * 同步防回滚与密文替换守卫状态库 (Rollback, Fork & Substitution Guard)
 *
 * 按 (namespace, vaultId) 持久化本地高水位序列号 (highWaterSeq) 与最近一次已验签密文摘要 (lastCipherHash)：
 * 1. 阻断恶意中继将远端快照回退至旧版本 (incomingSeq < localHighWaterSeq)。
 * 2. 阻断恶意中继在相同序列号下替换为不同密文 (incomingSeq == localHighWaterSeq && cipherHash != localLastCipherHash)。
 * 3. 线性推进 (incomingSeq == localHighWaterSeq + 1) 时强校验 prevHash == localLastCipherHash，
 *    且当 localHighWaterSeq > 0 时严禁静默接受 genesis 重置分叉，彻底阻断伪造分支替换。
 * 4. 任何历史版本恢复（含恢复 V1/V2 seq=0）绝不降低 highWaterSeq 或清空 TOFU 状态，
 *    保持 max(current.highWaterSeq, restoredSeq) 及单调链连续性。
 * 5. SharedPreferencesStorage 使用同步 .commit() 与进程级 (prefsName, namespace, vaultId) 锁，消除强杀丢状态与多实例竞态。
 */
class RollbackStateStore(
    private val storage: Storage,
    private val originalRelay: String? = null,
    private val relayPrefix: String = ""
) {
    interface Storage {
        val lockScopeId: String
            get() = "storage:${System.identityHashCode(this)}"

        fun getLong(key: String, defaultValue: Long): Long
        fun getString(key: String, defaultValue: String): String
        fun putState(
            seqKey: String,
            seq: Long,
            hashKey: String,
            hash: String,
            updatedKey: String,
            updatedAtMs: Long
        )
        fun removeState(seqKey: String, hashKey: String, updatedKey: String)
    }

    class SharedPreferencesStorage(
        context: Context,
        private val prefsName: String = DEFAULT_PREFS_NAME
    ) : Storage {
        private val prefs = context.applicationContext.getSharedPreferences(prefsName, Context.MODE_PRIVATE)

        override val lockScopeId: String = "prefs:$prefsName"

        override fun getLong(key: String, defaultValue: Long): Long = prefs.getLong(key, defaultValue)

        override fun getString(key: String, defaultValue: String): String =
            prefs.getString(key, defaultValue) ?: defaultValue

        override fun putState(
            seqKey: String,
            seq: Long,
            hashKey: String,
            hash: String,
            updatedKey: String,
            updatedAtMs: Long
        ) {
            val saved = prefs.edit()
                .putLong(seqKey, seq)
                .putString(hashKey, hash)
                .putLong(updatedKey, updatedAtMs)
                .commit()
            check(saved) { "同步水位未写入磁盘" }
        }

        override fun removeState(seqKey: String, hashKey: String, updatedKey: String) {
            prefs.edit()
                .remove(seqKey)
                .remove(hashKey)
                .remove(updatedKey)
                .commit()
        }
    }

    class InMemoryStorage : Storage {
        private val longs = ConcurrentHashMap<String, Long>()
        private val strings = ConcurrentHashMap<String, String>()

        override fun getLong(key: String, defaultValue: Long): Long = longs[key] ?: defaultValue

        override fun getString(key: String, defaultValue: String): String = strings[key] ?: defaultValue

        override fun putState(
            seqKey: String,
            seq: Long,
            hashKey: String,
            hash: String,
            updatedKey: String,
            updatedAtMs: Long
        ) {
            longs[seqKey] = seq
            strings[hashKey] = hash
            longs[updatedKey] = updatedAtMs
        }

        override fun removeState(seqKey: String, hashKey: String, updatedKey: String) {
            longs.remove(seqKey)
            strings.remove(hashKey)
            longs.remove(updatedKey)
        }
    }

    data class WatermarkState(
        val highWaterSeq: Long,
        val lastCipherHash: String,
        val updatedAtMs: Long
    )

    sealed class ValidationResult {
        data object Accepted : ValidationResult()
        data object AlreadyAtLatest : ValidationResult()
        data class RollbackBlocked(
            val localHighWaterSeq: Long,
            val remoteSeq: Long,
            val reason: String
        ) : ValidationResult()
        data class ForkOrSubstitutionBlocked(
            val reason: String
        ) : ValidationResult()
    }

    /** The original relay keeps all legacy keys, even for vaults not yet unlocked after upgrade. */
    fun forRelay(namespace: SyncNamespace, baseUrl: String): RollbackStateStore {
        val original = originalRelay ?: return this
        check(original.isNotEmpty()) { "中继同步状态未保存，请检查存储空间后重试" }
        val scope = relayId(namespace, baseUrl)
        val prefix = if (scope == original) "" else "${scope}_"
        return if (prefix == relayPrefix) this else RollbackStateStore(storage, original, prefix)
    }

    fun getState(namespace: SyncNamespace, vaultId: String): WatermarkState =
        synchronized(lockFor(namespace, vaultId)) {
            val keys = keysFor(namespace, vaultId)
            WatermarkState(
                highWaterSeq = storage.getLong(keys.seqKey, 0L),
                lastCipherHash = storage.getString(keys.hashKey, ""),
                updatedAtMs = storage.getLong(keys.updatedKey, 0L)
            )
        }

    /**
     * 校验来自远端或外部导入的 V3 信封序列号、prevHash 链与密文摘要。
     */
    fun validateIncoming(
        namespace: SyncNamespace,
        vaultId: String,
        incomingSeq: Long,
        incomingPrevHash: String,
        incomingCipherHash: String,
        allowHistoricalRestore: Boolean = false
    ): ValidationResult = synchronized(lockFor(namespace, vaultId)) {
        val state = getState(namespace, vaultId)
        val localHighWaterSeq = state.highWaterSeq
        val localLastCipherHash = state.lastCipherHash

        if (incomingSeq < 0L) {
            return@synchronized ValidationResult.RollbackBlocked(
                localHighWaterSeq = localHighWaterSeq,
                remoteSeq = incomingSeq,
                reason = "远端同步序列号非法 ($incomingSeq)"
            )
        }

        if (incomingPrevHash.isBlank()) {
            return@synchronized ValidationResult.ForkOrSubstitutionBlocked(
                reason = "远端信封缺少有效 prevHash"
            )
        }

        // 首次接入尚未建立水位线时直接放行（TOFU）
        if (localHighWaterSeq == 0L && localLastCipherHash.isEmpty()) {
            return@synchronized ValidationResult.Accepted
        }

        if (!allowHistoricalRestore && incomingSeq < localHighWaterSeq) {
            return@synchronized ValidationResult.RollbackBlocked(
                localHighWaterSeq = localHighWaterSeq,
                remoteSeq = incomingSeq,
                reason = "检测到疑似回滚攻击：远端版本序列号 ($incomingSeq) 低于本地高水位 ($localHighWaterSeq)"
            )
        }

        if (incomingSeq == localHighWaterSeq && localLastCipherHash.isNotEmpty()) {
            if (incomingCipherHash.equals(localLastCipherHash, ignoreCase = true)) {
                return@synchronized ValidationResult.AlreadyAtLatest
            }
            if (!allowHistoricalRestore) {
                return@synchronized ValidationResult.ForkOrSubstitutionBlocked(
                    reason = "检测到同序号密文替换/分叉：seq=$incomingSeq 的远端密文哈希与本地已验签记录不一致"
                )
            }
        }

        // prevHash 链校验：非显式历史恢复时，阻断线性分叉与非法 genesis 重置
        if (!allowHistoricalRestore && localHighWaterSeq > 0L) {
            if (incomingSeq == localHighWaterSeq + 1L && localLastCipherHash.isNotBlank()) {
                if (!incomingPrevHash.equals(localLastCipherHash, ignoreCase = true)) {
                    return@synchronized ValidationResult.ForkOrSubstitutionBlocked(
                        reason = "检测到 prevHash 链分叉/伪造：seq=$incomingSeq 期望 prevHash=$localLastCipherHash，实际=$incomingPrevHash"
                    )
                }
            } else if (incomingSeq > localHighWaterSeq &&
                incomingPrevHash.equals(ZeroTrustEnvelopeV3.GENESIS_PREV_HASH, ignoreCase = true)
            ) {
                return@synchronized ValidationResult.ForkOrSubstitutionBlocked(
                    reason = "检测到非法 genesis 重置分叉：本地高水位 seq=$localHighWaterSeq 不允许回连 genesis"
                )
            }
        }

        ValidationResult.Accepted
    }

    /**
     * 生成下一次对外推送使用的 (nextSeq, prevHash) 链式元数据。
     */
    fun nextOutgoingMetadata(namespace: SyncNamespace, vaultId: String): Pair<Long, String> =
        synchronized(lockFor(namespace, vaultId)) {
            val state = getState(namespace, vaultId)
            val nextSeq = state.highWaterSeq + 1L
            val prevHash = state.lastCipherHash.ifBlank { ZeroTrustEnvelopeV3.GENESIS_PREV_HASH }
            nextSeq to prevHash
        }

    /**
     * 记录已验签接受的远端快照或本地推送成功的新版本（严格单调推进，绝不回退）。
     */
    fun recordAccepted(
        namespace: SyncNamespace,
        vaultId: String,
        seq: Long,
        cipherHash: String,
        nowMs: Long = System.currentTimeMillis()
    ) = synchronized(lockFor(namespace, vaultId)) {
        require(seq >= 0L) { "Sequence number must be non-negative: $seq" }
        val normalizedHash = cipherHash.trim().lowercase(Locale.US)
        val current = getState(namespace, vaultId)
        if (seq < current.highWaterSeq) {
            return@synchronized
        }
        if (seq == current.highWaterSeq && current.lastCipherHash.isNotBlank()) {
            return@synchronized
        }
        val keys = keysFor(namespace, vaultId)
        storage.putState(
            seqKey = keys.seqKey,
            seq = seq,
            hashKey = keys.hashKey,
            hash = normalizedHash,
            updatedKey = keys.updatedKey,
            updatedAtMs = nowMs
        )
    }

    /**
     * 用户显式授权历史版本恢复后的水位线处理：
     * 绝不降低 highWaterSeq、绝不清空或污染现有 TOFU 状态（即使恢复 V1/V2 seq=0）。
     * 保持 max(current.highWaterSeq, restoredSeq) 与对应 lastCipherHash 一致，
     * 使后续 pushNewVersion 自然以 highWaterSeq + 1 接续现有哈希链并被其他设备安全接受。
     */
    fun recordHistoricalRestore(
        namespace: SyncNamespace,
        vaultId: String,
        restoredSeq: Long,
        cipherHash: String,
        nowMs: Long = System.currentTimeMillis()
    ) = synchronized(lockFor(namespace, vaultId)) {
        require(restoredSeq >= 0L) { "Restored sequence number must be non-negative: $restoredSeq" }
        val normalizedHash = cipherHash.trim().lowercase(Locale.US)
        val current = getState(namespace, vaultId)

        // 任何历史恢复（含 V1/V2 seq=0）绝不可降低高水位或清空既有高水位状态
        if (restoredSeq < current.highWaterSeq) {
            return@synchronized
        }
        // 当恢复的是更旧/遗留 seq=0 且未建立 V3 哈希时，不写入空状态破坏 TOFU 逻辑
        if (restoredSeq == 0L && normalizedHash.isEmpty()) {
            return@synchronized
        }
        // 若与当前高水位相等且已有已验签哈希，保持既有哈希不被覆盖
        if (restoredSeq == current.highWaterSeq && current.lastCipherHash.isNotBlank()) {
            return@synchronized
        }

        val keys = keysFor(namespace, vaultId)
        storage.putState(
            seqKey = keys.seqKey,
            seq = restoredSeq,
            hashKey = keys.hashKey,
            hash = normalizedHash,
            updatedKey = keys.updatedKey,
            updatedAtMs = nowMs
        )
    }

    fun clear(namespace: SyncNamespace, vaultId: String) = synchronized(lockFor(namespace, vaultId)) {
        val keys = keysFor(namespace, vaultId)
        storage.removeState(keys.seqKey, keys.hashKey, keys.updatedKey)
    }

    private data class StateKeys(
        val seqKey: String,
        val hashKey: String,
        val updatedKey: String
    )

    private fun keysFor(namespace: SyncNamespace, vaultId: String): StateKeys {
        val cleanVaultId = vaultId.trim().lowercase(Locale.US)
        require(cleanVaultId.isNotEmpty()) { "vaultId must not be blank" }
        val prefix = "$relayPrefix${namespace.wireValue}_$cleanVaultId"
        return StateKeys(
            seqKey = "${prefix}_seq",
            hashKey = "${prefix}_hash",
            updatedKey = "${prefix}_updated_at"
        )
    }

    private fun lockFor(namespace: SyncNamespace, vaultId: String): Any {
        val cleanVaultId = vaultId.trim().lowercase(Locale.US)
        require(cleanVaultId.isNotEmpty()) { "vaultId must not be blank" }
        val key = "${storage.lockScopeId}|$relayPrefix${namespace.wireValue}|$cleanVaultId"
        return processVaultLocks.computeIfAbsent(key) { Any() }
    }

    companion object {
        const val DEFAULT_PREFS_NAME = "zt_sync_rollback_guard"
        private val processVaultLocks = ConcurrentHashMap<String, Any>()

        internal fun relayId(namespace: SyncNamespace, url: String): String {
            val endpoint = RelayEndpointValidator.resolveVersionEndpoint(url, namespace)
            val uri = java.net.URI(endpoint).normalize()
            val scheme = uri.scheme.lowercase(Locale.ROOT)
            val host = uri.host.lowercase(Locale.ROOT)
            val port = if (uri.port >= 0) uri.port else if (scheme == "https") 443 else 80
            val canonical = "$scheme://$host:$port${uri.rawPath}"
            return java.security.MessageDigest.getInstance("SHA-256")
                .digest(canonical.toByteArray()).joinToString("") { "%02x".format(it) }
        }

        @Synchronized
        fun createForRelay(context: Context, namespace: SyncNamespace, activeUrl: String): RollbackStateStore {
            val prefs = context.applicationContext.getSharedPreferences(DEFAULT_PREFS_NAME, Context.MODE_PRIVATE)
            val name = "${namespace.wireValue}_original_relay"
            val original = prefs.getString(name, null) ?: run {
                val scope = try {
                    relayId(namespace, activeUrl)
                } catch (_: Exception) {
                    relayId(namespace, namespace.defaultBaseUrl)
                }
                if (prefs.edit().putString(name, scope).commit()) scope else ""
            }
            return RollbackStateStore(SharedPreferencesStorage(context), original)
        }

        fun create(context: Context, prefsName: String = DEFAULT_PREFS_NAME): RollbackStateStore {
            return RollbackStateStore(SharedPreferencesStorage(context, prefsName))
        }
    }
}
