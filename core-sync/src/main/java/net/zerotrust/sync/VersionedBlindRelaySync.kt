package net.zerotrust.sync

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import net.zerotrust.crypto.SyncKeyStore
import java.util.Arrays
import java.util.concurrent.ConcurrentHashMap

/**
 * 泛型多版本零知识盲中继同步协调引擎（跨 :authenticator 与 :secure-notes 复用）
 *
 * 特性：
 * 1. 自动封装 ZeroTrustEnvelopeV3（AEAD 0x02 + 完整外层 AAD + 单调 seq 与 prevHash 链）。
 * 2. 推送通过金库级 Mutex 串行化 nextOutgoingMetadata -> seal -> push -> recordAccepted，消除并发推包 TOCTOU。
 * 3. 拉取时严格串行下载与解密（防多版本并发 Argon2id 触发 OOM），支持 newest-first / oldest-first 批次统一推进最大 seq 水位线，
 *    避免同批次先处理高序号后自阻断低序号；历史恢复绝不降级 highWaterSeq 或重置 TOFU。
 * 4. 对来自不可信中继的 Legacy V1 外层 deletedTombstones 默认不自动注入（trustLegacyV1OuterTombstones=false），
 *    同时保留在 untrustedLegacyOuterTombstones 供上层按需向用户提示确认。
 */
class VersionedBlindRelaySync<TSnapshot>(
    val namespace: SyncNamespace,
    private val rollbackStore: RollbackStateStore,
    private val decodeJsonSnapshot: (ByteArray) -> TSnapshot,
    private val userAgent: String = SyncNamespace.DEFAULT_USER_AGENT
) {
    sealed class VersionListResult {
        data class Success(
            val totalVersions: Int,
            val maxVersions: Int,
            val versions: List<RelayApiClient.RemoteVersionMeta>
        ) : VersionListResult()
        data class Failure(val error: String, val httpCode: Int? = null) : VersionListResult()
    }

    sealed class VersionPushResult {
        data class Success(
            val versionId: String,
            val serverTime: Long,
            val clientTime: Long,
            val totalVersions: Int,
            val maxVersions: Int,
            val seq: Long,
            val cipherSha256Hex: String
        ) : VersionPushResult()
        data class Failure(val error: String, val httpCode: Int? = null) : VersionPushResult()
    }

    data class DecryptedVersion<TSnapshot>(
        val versionId: String,
        val serverTime: Long,
        val clientTime: Long,
        val sourceFormat: LegacyEnvelopeDecoder.SourceFormat,
        val seq: Long,
        val prevHash: String,
        val cipherHash: String,
        val legacyOuterTombstones: Set<String>,
        val snapshot: TSnapshot,
        val untrustedLegacyOuterTombstones: Set<String> = emptySet()
    )

    data class PullVersionsOutcome(
        val processedCount: Int,
        val skippedAlreadyAtLatestCount: Int,
        val failedVersions: List<Pair<String, String>>,
        val blockedVersions: List<Pair<String, String>>
    )

    /**
     * An empty version index can still have a scoped single-packet legacy vault.
     * Only a fresh relay with a confirmed empty slot permits a first push.
     */
    suspend fun initialSnapshot(relay: RelayConnection, key: CharArray): TSnapshot? =
        withContext(Dispatchers.Default) {
            val store = rollbackStore.forRelay(namespace, relay.baseUrl)
            val id = SyncKeyStore.deriveVaultId(key, namespace.wireValue)
            check(store.getState(namespace, id).highWaterSeq == 0L) {
                "已同步的云端版本列表变为空，请核对中继与历史记录"
            }
            when (val pull = RelayApiClient.pullPacket(relay.baseUrl, namespace, key, relay.admissionKey, userAgent)) {
                RelayApiClient.PullOutcome.EmptyVault -> null
                is RelayApiClient.PullOutcome.Failure -> throw pull.error
                is RelayApiClient.PullOutcome.Success -> {
                    ensureActive()
                    LegacyEnvelopeDecoder.decode(pull.packetJson, key, namespace).use { packet ->
                        val decision = store.validateIncoming(namespace, id, packet.seq, packet.prevHash, packet.cipherHash)
                        check(decision is RollbackStateStore.ValidationResult.Accepted ||
                            decision is RollbackStateStore.ValidationResult.AlreadyAtLatest) { "旧版云端数据与本地记录不符" }
                        // Only the authenticated inner JSON is supplied to the merge planner.
                        val snapshot = decodeJsonSnapshot(packet.plainJsonBytes)
                        ensureActive()
                        if (packet.seq > 0) store.recordAccepted(namespace, id, packet.seq, packet.cipherHash)
                        snapshot
                    }
                }
            }
        }

    suspend fun listRecentVersions(
        serverBaseUrl: String,
        syncKeyChars: CharArray,
        limit: Int = 10,
        relayAdmissionKey: CharArray? = null
    ): VersionListResult = withContext(Dispatchers.IO) {
        val keyClone = syncKeyChars.clone()
        val admissionClone = relayAdmissionKey?.clone()
        try {
            when (
                val outcome = RelayApiClient.listVersions(
                    serverBaseUrl = serverBaseUrl,
                    namespace = namespace,
                    limit = limit,
                    syncKeyChars = keyClone,
                    relayAdmissionKey = admissionClone,
                    userAgent = userAgent
                )
            ) {
                is RelayApiClient.VersionListOutcome.Success -> VersionListResult.Success(
                    totalVersions = outcome.totalVersions,
                    maxVersions = outcome.maxVersions,
                    versions = outcome.versions
                )
                is RelayApiClient.VersionListOutcome.Failure -> VersionListResult.Failure(
                    error = outcome.error.message ?: "获取版本列表失败",
                    httpCode = outcome.httpCode
                )
            }
        } finally {
            Arrays.fill(keyClone, '\u0000')
            if (admissionClone != null) Arrays.fill(admissionClone, '\u0000')
        }
    }

    /**
     * 将明文快照 JSON 封装为 V3 认证信封并推送为全新云端版本，金库级串行锁消除并发 TOCTOU，成功后自动推进高水位。
     */
    suspend fun pushNewVersion(
        serverBaseUrl: String,
        plainJsonBytes: ByteArray,
        syncKeyChars: CharArray,
        deviceId: String = "Unknown",
        timestamp: Long = System.currentTimeMillis(),
        kdfParams: ZeroTrustEnvelopeV3.KdfParams = ZeroTrustEnvelopeV3.KdfParams(),
        relayAdmissionKey: CharArray? = null
    ): VersionPushResult = withContext(Dispatchers.Default) {
        val keyClone = syncKeyChars.clone()
        val admissionClone = relayAdmissionKey?.clone()
        val plainCopy = plainJsonBytes.clone()
        try {
            val watermarks = rollbackStore.forRelay(namespace, serverBaseUrl)
            val vaultId = SyncKeyStore.deriveVaultId(keyClone, namespace.wireValue)
            pushMutexFor(namespace, vaultId).withLock {
                val (nextSeq, prevHash) = watermarks.nextOutgoingMetadata(namespace, vaultId)

                val envelopeJson = ZeroTrustEnvelopeV3.seal(
                    plainBytes = plainCopy,
                    syncKeyChars = keyClone,
                    namespace = namespace,
                    seq = nextSeq,
                    prevHash = prevHash,
                    timestamp = timestamp,
                    deviceId = deviceId,
                    kdfParams = kdfParams
                )
                val cipherHash = ZeroTrustEnvelopeV3.extractPlainMetadata(envelopeJson).cipherSha256Hex

                when (
                    val outcome = RelayApiClient.pushVersionPacket(
                        serverBaseUrl = serverBaseUrl,
                        payloadJson = envelopeJson,
                        namespace = namespace,
                        syncKeyChars = keyClone,
                        relayAdmissionKey = admissionClone,
                        userAgent = userAgent
                    )
                ) {
                    is RelayApiClient.VersionPushOutcome.Success -> {
                        watermarks.recordAccepted(
                            namespace = namespace,
                            vaultId = vaultId,
                            seq = nextSeq,
                            cipherHash = cipherHash,
                            nowMs = outcome.serverTime
                        )
                        VersionPushResult.Success(
                            versionId = outcome.versionId,
                            serverTime = outcome.serverTime,
                            clientTime = outcome.clientTime,
                            totalVersions = outcome.totalVersions,
                            maxVersions = outcome.maxVersions,
                            seq = nextSeq,
                            cipherSha256Hex = cipherHash
                        )
                    }
                    is RelayApiClient.VersionPushOutcome.Failure -> VersionPushResult.Failure(
                        error = outcome.error.message ?: "推送新版本失败",
                        httpCode = outcome.httpCode
                    )
                }
            }
        } catch (e: Exception) {
            VersionPushResult.Failure(e.message ?: "加密推送失败")
        } finally {
            Arrays.fill(plainCopy, 0.toByte())
            Arrays.fill(keyClone, '\u0000')
            if (admissionClone != null) Arrays.fill(admissionClone, '\u0000')
        }
    }

    /**
     * 顺序拉取、防回滚/防分叉校验并流式解密选定版本（兼容 V3 与历史 V1/V2）。
     * 批次内先完成全部校验与快照交付，最后统一按批次最大 V3 seq 推进水位线，彻底避免 newest-first 批次自阻断。
     */
    suspend fun pullLatestOrHistoricalVersions(
        serverBaseUrl: String,
        syncKeyChars: CharArray,
        selectedVersions: List<RelayApiClient.RemoteVersionMeta>,
        allowHistoricalRestore: Boolean = false,
        updateWatermark: Boolean = true,
        relayAdmissionKey: CharArray? = null,
        trustLegacyV1OuterTombstones: Boolean = false,
        onProgress: (current: Int, total: Int, versionId: String) -> Unit = { _, _, _ -> },
        onSnapshot: (DecryptedVersion<TSnapshot>) -> Unit
    ): PullVersionsOutcome = withContext(Dispatchers.Default) {
        val keyClone = syncKeyChars.clone()
        val admissionClone = relayAdmissionKey?.clone()
        val failed = mutableListOf<Pair<String, String>>()
        val blocked = mutableListOf<Pair<String, String>>()
        var processedCount = 0
        var skippedAlreadyAtLatestCount = 0

        try {
            val watermarks = rollbackStore.forRelay(namespace, serverBaseUrl)
            val vaultId = SyncKeyStore.deriveVaultId(keyClone, namespace.wireValue)
            val total = selectedVersions.size
            var maxAcceptedV3Seq = -1L
            var maxAcceptedV3Hash = ""

            for (i in 0 until total) {
                ensureActive()
                val meta = selectedVersions[i]
                onProgress(i + 1, total, meta.versionId)

                val fetchOutcome = RelayApiClient.fetchVersionPacket(
                    serverBaseUrl = serverBaseUrl,
                    versionId = meta.versionId,
                    namespace = namespace,
                    syncKeyChars = keyClone,
                    relayAdmissionKey = admissionClone,
                    userAgent = userAgent
                )

                when (fetchOutcome) {
                    is RelayApiClient.VersionFetchOutcome.NotFound -> {
                        failed.add(meta.versionId to "云端版本已不存在或被淘汰")
                    }
                    is RelayApiClient.VersionFetchOutcome.Failure -> {
                        failed.add(meta.versionId to (fetchOutcome.error.message ?: "下载失败"))
                    }
                    is RelayApiClient.VersionFetchOutcome.Success -> {
                        try {
                            LegacyEnvelopeDecoder.decode(
                                rawJsonOrArmored = fetchOutcome.packetJson,
                                syncKeyChars = keyClone,
                                expectedNamespace = namespace
                            ).use { decoded ->
                                val validation = watermarks.validateIncoming(
                                    namespace = namespace,
                                    vaultId = vaultId,
                                    incomingSeq = decoded.seq,
                                    incomingPrevHash = decoded.prevHash,
                                    incomingCipherHash = decoded.cipherHash,
                                    allowHistoricalRestore = allowHistoricalRestore
                                )
                                val untrustedOuter = decoded.untrustedOuterTombstones
                                val effectiveOuter = if (
                                    trustLegacyV1OuterTombstones &&
                                    decoded.sourceFormat == LegacyEnvelopeDecoder.SourceFormat.AUTH_BACKUP_V1
                                ) {
                                    untrustedOuter
                                } else {
                                    emptySet()
                                }
                                when (validation) {
                                    is RollbackStateStore.ValidationResult.RollbackBlocked -> {
                                        blocked.add(meta.versionId to validation.reason)
                                    }
                                    is RollbackStateStore.ValidationResult.ForkOrSubstitutionBlocked -> {
                                        blocked.add(meta.versionId to validation.reason)
                                    }
                                    is RollbackStateStore.ValidationResult.AlreadyAtLatest -> {
                                        skippedAlreadyAtLatestCount++
                                        val snapshot = decodeJsonSnapshot(decoded.plainJsonBytes)
                                        onSnapshot(
                                            DecryptedVersion(
                                                versionId = meta.versionId,
                                                serverTime = fetchOutcome.serverTime,
                                                clientTime = if (fetchOutcome.clientTime > 0L) fetchOutcome.clientTime else decoded.timestamp,
                                                sourceFormat = decoded.sourceFormat,
                                                seq = decoded.seq,
                                                prevHash = decoded.prevHash,
                                                cipherHash = decoded.cipherHash,
                                                legacyOuterTombstones = effectiveOuter,
                                                snapshot = snapshot,
                                                untrustedLegacyOuterTombstones = untrustedOuter
                                            )
                                        )
                                        processedCount++
                                    }
                                    is RollbackStateStore.ValidationResult.Accepted -> {
                                        val snapshot = decodeJsonSnapshot(decoded.plainJsonBytes)
                                        onSnapshot(
                                            DecryptedVersion(
                                                versionId = meta.versionId,
                                                serverTime = fetchOutcome.serverTime,
                                                clientTime = if (fetchOutcome.clientTime > 0L) fetchOutcome.clientTime else decoded.timestamp,
                                                sourceFormat = decoded.sourceFormat,
                                                seq = decoded.seq,
                                                prevHash = decoded.prevHash,
                                                cipherHash = decoded.cipherHash,
                                                legacyOuterTombstones = effectiveOuter,
                                                snapshot = snapshot,
                                                untrustedLegacyOuterTombstones = untrustedOuter
                                            )
                                        )
                                        if (decoded.sourceFormat == LegacyEnvelopeDecoder.SourceFormat.ENVELOPE_V3 &&
                                            decoded.seq > maxAcceptedV3Seq
                                        ) {
                                            maxAcceptedV3Seq = decoded.seq
                                            maxAcceptedV3Hash = decoded.cipherHash
                                        }
                                        processedCount++
                                    }
                                }
                            }
                        } catch (e: Exception) {
                            failed.add(meta.versionId to (e.message ?: "解密失败 (同步密钥不匹配或密文损坏)"))
                        }
                    }
                }
            }

            // 批次结束后按最大 V3 seq 统一推进水位线；历史恢复亦只保高不降级、不重置 TOFU
            ensureActive()
            if (updateWatermark && blocked.isEmpty() && maxAcceptedV3Seq >= 0L) {
                if (allowHistoricalRestore) {
                    watermarks.recordHistoricalRestore(
                        namespace = namespace,
                        vaultId = vaultId,
                        restoredSeq = maxAcceptedV3Seq,
                        cipherHash = maxAcceptedV3Hash
                    )
                } else {
                    watermarks.recordAccepted(
                        namespace = namespace,
                        vaultId = vaultId,
                        seq = maxAcceptedV3Seq,
                        cipherHash = maxAcceptedV3Hash
                    )
                }
            }
        } finally {
            Arrays.fill(keyClone, '\u0000')
            if (admissionClone != null) Arrays.fill(admissionClone, '\u0000')
        }

        PullVersionsOutcome(
            processedCount = processedCount,
            skippedAlreadyAtLatestCount = skippedAlreadyAtLatestCount,
            failedVersions = failed,
            blockedVersions = blocked
        )
    }

    companion object {
        private val pushMutexes = ConcurrentHashMap<String, Mutex>()

        private fun pushMutexFor(namespace: SyncNamespace, vaultId: String): Mutex =
            pushMutexes.computeIfAbsent("${namespace.wireValue}|$vaultId") { Mutex() }
    }
}
