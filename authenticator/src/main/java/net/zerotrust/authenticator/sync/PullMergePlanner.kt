package net.zerotrust.authenticator.sync

import net.zerotrust.authenticator.AccountPolicy
import net.zerotrust.authenticator.OtpType
import net.zerotrust.authenticator.TotpAccount
import java.util.Locale
import java.util.UUID

/**
 * 纯 Kotlin 实现的多版本 2FA 账号两阶段查重与冲突规划器（无 Android 框架依赖，便于高覆盖度单测）。
 */
object PullMergePlanner {

    enum class LocalConflictChoice {
        KEEP_LOCAL,
        USE_REMOTE,
        KEEP_BOTH
    }

    data class AccountIdentityKey(
        val issuer: String,
        val name: String
    ) {
        companion object {
            fun fromAccount(account: TotpAccount): AccountIdentityKey {
                return AccountIdentityKey(
                    issuer = account.issuer.trim().lowercase(Locale.US),
                    name = account.name.trim().lowercase(Locale.US)
                )
            }
        }
    }

    data class VersionAccountsSnapshot(
        val versionId: String,
        val versionTimestamp: Long,
        val accounts: List<TotpAccount>
    )

    data class VersionAccountVariant(
        val versionId: String,
        val versionTimestamp: Long,
        val account: TotpAccount
    )

    data class CrossVersionConflict(
        val identity: AccountIdentityKey,
        val displayName: String,
        val variants: List<VersionAccountVariant>
    )

    data class CrossVersionPlanResult(
        val autoResolved: List<TotpAccount>,
        val conflicts: List<CrossVersionConflict>
    )

    data class LocalConflict(
        val identity: AccountIdentityKey,
        val displayName: String,
        val cloudCandidate: TotpAccount,
        val localAccount: TotpAccount
    )

    data class LocalMergePlan(
        val toAdd: List<TotpAccount>,
        val skippedIdentical: List<TotpAccount>,
        val localConflicts: List<LocalConflict>,
        val previouslyDeleted: List<TotpAccount>
    )

    fun normalizeSecret(secret: String): String {
        return secret.trim().replace(" ", "").replace("-", "").replace("=", "").uppercase(Locale.US)
    }

    fun normalizeAlgorithm(algo: String): String {
        return when (algo.trim().uppercase(Locale.US)) {
            "SHA256", "HMACSHA256" -> "HMACSHA256"
            "SHA512", "HMACSHA512" -> "HMACSHA512"
            else -> "HMACSHA1"
        }
    }

    /**
     * 判断两个账号的核心动态码生成配置是否完全一致。
     * HOTP 忽略 counter 差异（后续通过 mergeHotpMaxCounter 统一取最大值）。
     */
    fun isSameValue(a: TotpAccount, b: TotpAccount): Boolean {
        if (normalizeSecret(a.secretKey) != normalizeSecret(b.secretKey)) return false
        if (a.otpType != b.otpType) return false
        if (normalizeAlgorithm(a.algorithm) != normalizeAlgorithm(b.algorithm)) return false
        if (a.digits != b.digits) return false
        if (a.otpType == OtpType.TOTP && a.period != b.period) return false
        return true
    }

    /**
     * 若为 HOTP 且核心配置一致，则保留最新元数据并取最大的 counter
     */
    fun mergeHotpMaxCounter(a: TotpAccount, b: TotpAccount): TotpAccount {
        val base = AccountPolicy.mergeMetadata(a, b)
        return if (a.otpType == OtpType.HOTP && isSameValue(a, b)) {
            base.copy(counter = maxOf(a.counter, b.counter))
        } else base
    }

    /**
     * 第一阶段：在选中的多个历史版本之间查重与解决冲突。
     */
    fun planCrossVersion(snapshots: List<VersionAccountsSnapshot>): CrossVersionPlanResult {
        if (snapshots.isEmpty()) {
            return CrossVersionPlanResult(emptyList(), emptyList())
        }

        // A rename keeps its stable vault ID. Choose one name before grouping across devices
        // so an old snapshot cannot re-create a moved or restored entry under a former name.
        val latestNames = mutableMapOf<String, TotpAccount>()
        val allVariants = mutableListOf<VersionAccountVariant>()
        for (snap in snapshots) {
            for (acc in snap.accounts) {
                val effectiveAcc = if (acc.updatedAt <= 0L && snap.versionTimestamp > 0L) {
                    acc.copy(updatedAt = snap.versionTimestamp)
                } else {
                    acc
                }
                val previous = latestNames[acc.id]
                latestNames[acc.id] = previous?.let { AccountPolicy.mergeMetadata(it, effectiveAcc) } ?: effectiveAcc
                allVariants.add(
                    VersionAccountVariant(
                        versionId = snap.versionId,
                        versionTimestamp = if (snap.versionTimestamp > 0L) snap.versionTimestamp else acc.updatedAt,
                        account = effectiveAcc
                    )
                )
            }
        }

        val groupedByIdentity = allVariants.groupBy {
            AccountIdentityKey.fromAccount(latestNames.getValue(it.account.id))
        }
        val autoResolved = mutableListOf<TotpAccount>()
        val conflicts = mutableListOf<CrossVersionConflict>()

        for ((key, variants) in groupedByIdentity) {
            if (variants.isEmpty()) continue
            var hasMismatch = false
            val first = variants[0].account
            for (i in 1 until variants.size) {
                if (!isSameValue(first, variants[i].account)) {
                    hasMismatch = true
                    break
                }
            }

            val displayName = first.issuer.ifBlank { first.name }
            if (!hasMismatch) {
                var merged = first
                for (i in 1 until variants.size) {
                    merged = mergeHotpMaxCounter(merged, variants[i].account)
                }
                autoResolved.add(merged)
            } else {
                val distinctVariants = mutableListOf<VersionAccountVariant>()
                for (v in variants) {
                    val existing = distinctVariants.find { isSameValue(it.account, v.account) }
                    if (existing == null) {
                        distinctVariants.add(v)
                    } else {
                        val latest = if (v.versionTimestamp > existing.versionTimestamp) v else existing
                        distinctVariants[distinctVariants.indexOf(existing)] = latest.copy(
                            account = mergeHotpMaxCounter(existing.account, v.account)
                        )
                    }
                }

                if (distinctVariants.size == 1) {
                    autoResolved.add(distinctVariants[0].account)
                } else {
                    conflicts.add(
                        CrossVersionConflict(
                            identity = key,
                            displayName = displayName,
                            variants = distinctVariants
                        )
                    )
                }
            }
        }

        return CrossVersionPlanResult(
            autoResolved = autoResolved,
            conflicts = conflicts
        )
    }

    /**
     * 第二阶段：将跨版本阶段已确定唯一值的云端候选账号与本机账号和删除墓碑进行比对。
     */
    fun planAgainstLocal(
        cloudCandidates: List<TotpAccount>,
        localAccounts: List<TotpAccount>,
        localTombstones: Set<String>
    ): LocalMergePlan {
        val toAdd = mutableListOf<TotpAccount>()
        val skippedIdentical = mutableListOf<TotpAccount>()
        val localConflicts = mutableListOf<LocalConflict>()
        val previouslyDeleted = mutableListOf<TotpAccount>()

        val localMap = localAccounts.associateBy { AccountIdentityKey.fromAccount(it) }

        val localById = localAccounts.associateBy { it.id }
        for (candidate in cloudCandidates) {
            val key = AccountIdentityKey.fromAccount(candidate)
            val isTombstoned = matchesTombstone(candidate, localTombstones)
            if (isTombstoned && !localMap.containsKey(key)) {
                previouslyDeleted.add(candidate)
                continue
            }

            val existingLocal = localById[candidate.id] ?: localMap[key]
            if (existingLocal == null) {
                toAdd.add(candidate)
            } else if (isSameValue(candidate, existingLocal)) {
                val merged = mergeHotpMaxCounter(existingLocal, candidate)
                val rename = merged.id == existingLocal.id &&
                    (merged.issuer != existingLocal.issuer || merged.name != existingLocal.name)
                if (rename || !AccountPolicy.sameMetadata(existingLocal, merged) || merged.counter > existingLocal.counter) {
                    toAdd.add(existingLocal.copy(
                        name = if (rename) merged.name else existingLocal.name,
                        issuer = if (rename) merged.issuer else existingLocal.issuer,
                        isPinned = merged.isPinned, tags = merged.tags, isTrashed = merged.isTrashed, trashedAt = merged.trashedAt,
                        counter = merged.counter, updatedAt = merged.updatedAt
                    ))
                } else {
                    skippedIdentical.add(existingLocal)
                }
            } else {
                localConflicts.add(
                    LocalConflict(
                        identity = key,
                        displayName = existingLocal.issuer.ifBlank { existingLocal.name },
                        cloudCandidate = candidate,
                        localAccount = existingLocal
                    )
                )
            }
        }

        return LocalMergePlan(
            toAdd = toAdd,
            skippedIdentical = skippedIdentical,
            localConflicts = localConflicts,
            previouslyDeleted = previouslyDeleted
        )
    }

    private fun matchesTombstone(account: TotpAccount, markers: Set<String>): Boolean =
        markers.isNotEmpty() && with(account) {
            id in markers || normalizedFingerprint() in markers || legacyNormalizedFingerprint() in markers ||
                tombstoneIdHash() in markers || tombstoneFingerprintHash() in markers ||
                tombstoneLegacyFingerprintHash() in markers
        }

    // Account tombstones have no clock. Only a two-way sync may ask to retire a live local
    // copy, and only the user's confirmed selection may actually do so.
    fun remoteDeletions(
        local: List<TotpAccount>,
        remote: List<TotpAccount>,
        markers: Set<String>
    ): List<TotpAccount> {
        val liveIds = remote.mapTo(hashSetOf()) { it.id }
        val identities = remote.mapTo(hashSetOf(), AccountIdentityKey::fromAccount)
        return local.filter {
            it.id !in liveIds && AccountIdentityKey.fromAccount(it) !in identities && matchesTombstone(it, markers)
        }
    }

    /** Only use a peer order for the same stable IDs or when all local rows also exist there. */
    fun newerOrder(source: List<TotpAccount>, target: List<TotpAccount>): List<String> {
        if (source.isEmpty()) return emptyList()
        val ids = source.map { it.id }
        if (ids == target.map { it.id } || !ids.toHashSet().containsAll(target.map { it.id })) return emptyList()
        if (source.size == target.size && source.maxOf { it.updatedAt } <= target.maxOf { it.updatedAt }) {
            return emptyList()
        }
        return ids
    }

    fun needsUpload(local: List<TotpAccount>, remote: List<TotpAccount>): Boolean {
        if (local.size != remote.size || newerOrder(local, remote).isNotEmpty()) return true
        val remoteByIdentity = remote.associateBy(AccountIdentityKey::fromAccount)
        return local.any { account ->
            val peer = remoteByIdentity[AccountIdentityKey.fromAccount(account)]
            peer == null || !isSameValue(account, peer) || !AccountPolicy.sameMetadata(account, peer) ||
                (account.id == peer.id && (account.name != peer.name || account.issuer != peer.issuer)) ||
                (account.otpType == OtpType.HOTP && account.counter > peer.counter)
        }
    }

    fun createKeepBothCopy(
        localAccount: TotpAccount,
        remoteCandidate: TotpAccount
    ): TotpAccount {
        val baseName = remoteCandidate.name.trim().ifBlank { "账号" }
        val distinctName = if (baseName.equals(localAccount.name.trim(), ignoreCase = true)) {
            "$baseName (云端副本)"
        } else {
            baseName
        }
        return remoteCandidate.copy(
            id = UUID.randomUUID().toString(),
            name = distinctName,
            isPinned = false,
            updatedAt = System.currentTimeMillis()
        )
    }

    /**
     * 将冲突页面上的三态选择（保留本地 / 采用云端 / 保留双方）与已删恢复勾选映射为最终写入三元组。
     */
    fun resolveMergeSelections(
        localPlan: LocalMergePlan,
        choices: Map<AccountIdentityKey, LocalConflictChoice>,
        restoreIds: Set<String>
    ): Triple<List<TotpAccount>, List<TotpAccount>, List<TotpAccount>> {
        val finalToAdd = localPlan.toAdd.toMutableList()
        val finalToUpdate = mutableListOf<TotpAccount>()
        for (conflict in localPlan.localConflicts) {
            when (choices[conflict.identity] ?: LocalConflictChoice.USE_REMOTE) {
                LocalConflictChoice.KEEP_LOCAL -> Unit
                LocalConflictChoice.USE_REMOTE -> finalToUpdate.add(conflict.cloudCandidate)
                LocalConflictChoice.KEEP_BOTH -> {
                    finalToAdd.add(createKeepBothCopy(conflict.localAccount, conflict.cloudCandidate))
                }
            }
        }
        val finalToRestore = localPlan.previouslyDeleted.filter { it.id in restoreIds }
        return Triple(finalToAdd, finalToUpdate, finalToRestore)
    }
}
