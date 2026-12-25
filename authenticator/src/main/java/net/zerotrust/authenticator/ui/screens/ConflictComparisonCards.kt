package net.zerotrust.authenticator.ui.screens

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.State
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import net.zerotrust.authenticator.OtpType
import net.zerotrust.authenticator.TotpAccount
import net.zerotrust.authenticator.TotpGenerator
import net.zerotrust.authenticator.sync.PullMergePlanner
import net.zerotrust.ui.components.BadgeTone
import net.zerotrust.ui.components.SectionCard
import net.zerotrust.ui.components.SecurityStatusBadge
import net.zerotrust.ui.components.VaultFormatters
import net.zerotrust.ui.theme.CompactMetaMonospaceStyle
import net.zerotrust.ui.theme.LocalZeroTrustColors
import net.zerotrust.ui.theme.MonospaceTabularStyle

private fun maskSecretPreview(secretKey: String, revealSecrets: Boolean): String {
    val normalized = PullMergePlanner.normalizeSecret(secretKey)
    if (revealSecrets) return normalized
    val tail = normalized.takeLast(4)
    return "•••••••• $tail"
}

@Composable
internal fun CrossVersionConflictCard(
    conflict: PullMergePlanner.CrossVersionConflict,
    selectedAccount: TotpAccount,
    currentSecondsState: State<Long>,
    revealSecrets: Boolean,
    onSelectVariant: (TotpAccount) -> Unit
) {
    val colors = LocalZeroTrustColors.current
    val title = conflict.variants.firstOrNull()?.account?.let {
        "${it.issuer.ifBlank { "未命名" }} · ${it.name.ifBlank { "默认账号" }}"
    } ?: conflict.displayName

    SectionCard(
        title = title,
        subtitle = "跨版本同一账号参数不一致，请选择要采纳的云端版本"
    ) {
        conflict.variants.forEach { variant ->
            val selected = PullMergePlanner.isSameValue(selectedAccount, variant.account)
            val otp = runCatching {
                TotpGenerator.generateForAccount(variant.account, currentSecondsState.value)
            }.getOrDefault("------")

            Surface(
                shape = RoundedCornerShape(14.dp),
                color = if (selected) colors.primaryContainer.copy(alpha = 0.45f) else colors.surfaceContainer,
                border = BorderStroke(1.dp, if (selected) colors.primary else colors.outlineVariant),
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { onSelectVariant(variant.account) }
            ) {
                Row(
                    modifier = Modifier.padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    RadioButton(
                        selected = selected,
                        onClick = { onSelectVariant(variant.account) }
                    )
                    Column(
                        modifier = Modifier.weight(1f),
                        verticalArrangement = Arrangement.spacedBy(3.dp)
                    ) {
                        Text(
                            text = "${variant.versionId} (${VaultFormatters.formatTimestamp(variant.versionTimestamp)})",
                            style = CompactMetaMonospaceStyle,
                            color = colors.textPrimary
                        )
                        Text(
                            text = "密钥: ${maskSecretPreview(variant.account.secretKey, revealSecrets)}",
                            style = CompactMetaMonospaceStyle,
                            color = colors.textSecondary
                        )
                        Text(
                            text = "实时码: $otp · ${variant.account.otpType.name} ${variant.account.digits}位",
                            style = MonospaceTabularStyle.copy(fontSize = MaterialTheme.typography.bodySmall.fontSize),
                            color = colors.primary
                        )
                    }
                }
            }
        }
    }
}

@Composable
internal fun LocalConflictSideBySideCard(
    conflict: PullMergePlanner.LocalConflict,
    choice: PullMergePlanner.LocalConflictChoice,
    currentSecondsState: State<Long>,
    revealSecrets: Boolean,
    onChoiceChange: (PullMergePlanner.LocalConflictChoice) -> Unit
) {
    val title = "${conflict.localAccount.issuer.ifBlank { "未命名" }} · ${conflict.localAccount.name.ifBlank { "默认账号" }}"
    SectionCard(
        title = title,
        subtitle = "本地与云端/导入记录的密钥或参数存在差异，请对照选择处理方式"
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            ConflictSideBox(
                label = "本地当前",
                tone = BadgeTone.INFO,
                account = conflict.localAccount,
                currentSecondsState = currentSecondsState,
                revealSecrets = revealSecrets,
                isHighlighted = choice == PullMergePlanner.LocalConflictChoice.KEEP_LOCAL ||
                    choice == PullMergePlanner.LocalConflictChoice.KEEP_BOTH,
                modifier = Modifier.weight(1f)
            )
            ConflictSideBox(
                label = "云端/导入",
                tone = BadgeTone.WARNING,
                account = conflict.cloudCandidate,
                currentSecondsState = currentSecondsState,
                revealSecrets = revealSecrets,
                isHighlighted = choice == PullMergePlanner.LocalConflictChoice.USE_REMOTE ||
                    choice == PullMergePlanner.LocalConflictChoice.KEEP_BOTH,
                modifier = Modifier.weight(1f)
            )
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            FilterChip(
                selected = choice == PullMergePlanner.LocalConflictChoice.KEEP_LOCAL,
                onClick = { onChoiceChange(PullMergePlanner.LocalConflictChoice.KEEP_LOCAL) },
                label = { Text("保留本地") },
                modifier = Modifier.weight(1f)
            )
            FilterChip(
                selected = choice == PullMergePlanner.LocalConflictChoice.USE_REMOTE,
                onClick = { onChoiceChange(PullMergePlanner.LocalConflictChoice.USE_REMOTE) },
                label = { Text("采用云端") },
                modifier = Modifier.weight(1f)
            )
            FilterChip(
                selected = choice == PullMergePlanner.LocalConflictChoice.KEEP_BOTH,
                onClick = { onChoiceChange(PullMergePlanner.LocalConflictChoice.KEEP_BOTH) },
                label = { Text("保留双方") },
                modifier = Modifier.weight(1f)
            )
        }
    }
}

@Composable
private fun ConflictSideBox(
    label: String,
    tone: BadgeTone,
    account: TotpAccount,
    currentSecondsState: State<Long>,
    revealSecrets: Boolean,
    isHighlighted: Boolean,
    modifier: Modifier = Modifier
) {
    val colors = LocalZeroTrustColors.current
    val otp = runCatching {
        TotpGenerator.generateForAccount(account, currentSecondsState.value)
    }.getOrDefault("------")

    Surface(
        shape = RoundedCornerShape(14.dp),
        color = if (isHighlighted) colors.primaryContainer.copy(alpha = 0.25f) else colors.surfaceContainer,
        border = BorderStroke(1.dp, if (isHighlighted) colors.primary else colors.outlineVariant),
        modifier = modifier
    ) {
        Column(
            modifier = Modifier.padding(10.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            SecurityStatusBadge(label = label, tone = tone)
            Text(
                text = otp,
                style = MonospaceTabularStyle.copy(fontSize = MaterialTheme.typography.titleMedium.fontSize),
                color = colors.primary
            )
            Text(
                text = maskSecretPreview(account.secretKey, revealSecrets),
                style = CompactMetaMonospaceStyle,
                color = colors.textPrimary,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
            Text(
                text = buildString {
                    append(account.otpType.name)
                    append(" · ")
                    append("${account.digits}位")
                    if (account.otpType == OtpType.TOTP) {
                        append(" · ${account.period}s")
                    } else {
                        append(" · #${account.counter}")
                    }
                },
                style = CompactMetaMonospaceStyle,
                color = colors.textSecondary
            )
            Text(
                text = VaultFormatters.formatTimestamp(account.updatedAt, "MM-dd HH:mm"),
                style = CompactMetaMonospaceStyle,
                color = colors.textMuted
            )
        }
    }
}
