package net.zerotrust.authenticator.migration

import net.zerotrust.authenticator.OtpType
import net.zerotrust.authenticator.TotpAccount

data class TokenImportPlan(
    val accounts: List<TotpAccount>,
    val added: Int,
    val advanced: Int,
    val skipped: Int
) {
    fun report(invalid: Int): String =
        "已导入 $added 个账号，更新 $advanced 个 HOTP 计数器，跳过 $skipped 个重复项，$invalid 个无效或不支持"

    companion object {
        fun create(local: List<TotpAccount>, incoming: List<TotpAccount>): TokenImportPlan {
            val byFingerprint = local.associateByTo(linkedMapOf()) { it.normalizedFingerprint() }
            val ids = local.mapTo(hashSetOf()) { it.id }
            var added = 0
            var advanced = 0
            var skipped = 0
            for (candidate in incoming) {
                val fingerprint = candidate.normalizedFingerprint()
                val existing = byFingerprint[fingerprint]
                when {
                    existing == null -> {
                        val fresh = if (ids.add(candidate.id)) candidate else candidate.copy(id = java.util.UUID.randomUUID().toString())
                        byFingerprint[fingerprint] = fresh
                        added++
                    }
                    existing.otpType == OtpType.HOTP && existing.counter < candidate.counter -> {
                        byFingerprint[fingerprint] = existing.copy(counter = candidate.counter, updatedAt = System.currentTimeMillis())
                        advanced++
                    }
                    else -> skipped++
                }
            }
            return TokenImportPlan(byFingerprint.values.toList(), added, advanced, skipped)
        }
    }
}
