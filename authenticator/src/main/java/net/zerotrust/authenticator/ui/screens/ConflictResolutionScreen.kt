package net.zerotrust.authenticator.ui.screens

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.ArrowBack
import androidx.compose.material.icons.rounded.CheckCircle
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.Checkbox
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.State
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateMapOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.launch
import net.zerotrust.authenticator.AuthSecurityPreferences
import net.zerotrust.authenticator.TotpAccount
import net.zerotrust.authenticator.sync.AuthSyncCoordinator
import net.zerotrust.authenticator.sync.PullMergePlanner
import net.zerotrust.crypto.PinAttemptLimiter
import net.zerotrust.ui.components.HardenSensitiveWindow
import net.zerotrust.ui.components.SectionCard
import net.zerotrust.ui.security.BiometricReAuthGate
import net.zerotrust.ui.security.PassphraseInputSheet
import net.zerotrust.ui.security.ReAuthAction
import net.zerotrust.ui.security.SecretInputMode
import net.zerotrust.ui.theme.LocalZeroTrustColors
import java.util.Arrays

/**
 * 全屏冲突解决与合并确认页面：
 * - 双侧并排卡片对比（默认脱敏隐藏密钥，支持切换显示）
 * - 每项可选「保留本地 / 采用云端 / 保留双方」
 * - 全页可滚动，彻底替代旧版受限 Dialog
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ConflictResolutionScreen(
    session: AuthSyncCoordinator.PendingMergeSession,
    localAccounts: List<TotpAccount>,
    localTombstones: Set<String>,
    currentSecondsState: State<Long>,
    isBusy: Boolean,
    activity: FragmentActivity? = null,
    isPrivacyMaskEnabled: Boolean = true,
    hasPinFallback: Boolean = false,
    pinAttemptLimiter: PinAttemptLimiter? = null,
    onVerifyFallbackPin: (suspend (CharArray) -> Boolean)? = null,
    onCancel: () -> Unit,
    onApplyMerge: (toAdd: List<TotpAccount>, toUpdate: List<TotpAccount>, toRestore: List<TotpAccount>) -> Unit
) {
    val colors = LocalZeroTrustColors.current
    val scope = rememberCoroutineScope()
    var revealSecrets by remember { mutableStateOf(false) }
    var showRevealPinSheet by remember { mutableStateOf(false) }
    var revealPinBusy by remember { mutableStateOf(false) }
    var revealPinError by remember { mutableStateOf<String?>(null) }

    HardenSensitiveWindow()

    val crossSelections = remember(session) {
        mutableStateMapOf<PullMergePlanner.AccountIdentityKey, TotpAccount>().apply {
            session.crossConflicts.forEach { c ->
                c.variants.firstOrNull()?.let { put(c.identity, it.account) }
            }
        }
    }

    val resolvedCloudCandidates = remember(
        session,
        crossSelections.toMap()
    ) {
        val fromCross = session.crossConflicts.mapNotNull { c ->
            crossSelections[c.identity] ?: c.variants.firstOrNull()?.account
        }
        session.autoResolvedCandidates + fromCross
    }

    val localPlan = remember(session, resolvedCloudCandidates, localAccounts, localTombstones) {
        val plan = PullMergePlanner.planAgainstLocal(
            cloudCandidates = resolvedCloudCandidates,
            localAccounts = localAccounts,
            localTombstones = localTombstones + session.remoteTombstones
        )
        plan.copy(previouslyDeleted = (plan.previouslyDeleted + session.remoteDeletions).distinctBy { it.id })
    }

    val localChoices = remember(localPlan) {
        mutableStateMapOf<PullMergePlanner.AccountIdentityKey, PullMergePlanner.LocalConflictChoice>().apply {
            localPlan.localConflicts.forEach { put(it.identity, PullMergePlanner.LocalConflictChoice.USE_REMOTE) }
        }
    }

    val restoreSelections = remember(localPlan) {
        mutableStateMapOf<String, Boolean>()
    }

    BackHandler(enabled = !isBusy, onBack = onCancel)

    Scaffold(
        containerColor = colors.background,
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text(
                            text = "冲突对比与合并确认",
                            style = MaterialTheme.typography.titleLarge
                        )
                        Text(
                            text = "来源: ${session.sourceLabel}",
                            style = MaterialTheme.typography.labelSmall,
                            color = colors.textMuted
                        )
                    }
                },
                navigationIcon = {
                    IconButton(onClick = onCancel, enabled = !isBusy) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Rounded.ArrowBack,
                            contentDescription = "取消合并"
                        )
                    }
                },
                actions = {
                    IconButton(onClick = {
                        if (revealSecrets) {
                            revealSecrets = false
                        } else if (!isPrivacyMaskEnabled) {
                            revealSecrets = true
                        } else if (activity != null) {
                            BiometricReAuthGate.promptReAuth(
                                activity = activity,
                                action = ReAuthAction.REVEAL_CONFLICT_SECRETS,
                                onSuccess = { revealSecrets = true },
                                onFallbackToPin = if (hasPinFallback && onVerifyFallbackPin != null) {
                                    { revealPinError = null; showRevealPinSheet = true }
                                } else null
                            )
                        } else if (hasPinFallback && onVerifyFallbackPin != null) {
                            revealPinError = null; showRevealPinSheet = true
                        } else {
                            revealSecrets = true
                        }
                    }) {
                        Icon(
                            imageVector = if (revealSecrets) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                            contentDescription = if (revealSecrets) "隐藏密钥" else "显示密钥",
                            tint = if (revealSecrets) colors.warning else colors.textPrimary
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = colors.background,
                    titleContentColor = colors.textPrimary,
                    navigationIconContentColor = colors.textPrimary
                )
            )
        },
        bottomBar = {
            Surface(
                color = colors.surfaceContainerLow,
                tonalElevation = 2.dp
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .navigationBarsPadding()
                        .padding(horizontal = 16.dp, vertical = 12.dp),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "新增 ${localPlan.toAdd.size} · 冲突 ${localPlan.localConflicts.size} · 跳过 ${localPlan.skippedIdentical.size}",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.textSecondary,
                        modifier = Modifier.weight(1f)
                    )
                    Button(
                        enabled = !isBusy,
                        onClick = {
                            val restoreIds = restoreSelections.filterValues { it }.keys
                            val (toAdd, toUpdate, toRestore) = PullMergePlanner.resolveMergeSelections(
                                localPlan = localPlan,
                                choices = localChoices.toMap(),
                                restoreIds = restoreIds
                            )
                            onApplyMerge(toAdd, toUpdate, toRestore)
                        }
                    ) {
                        Icon(
                            imageVector = Icons.Rounded.CheckCircle,
                            contentDescription = null,
                            modifier = Modifier.size(18.dp)
                        )
                        Spacer(modifier = Modifier.width(6.dp))
                        Text("应用合并")
                    }
                }
            }
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .imePadding()
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            SectionCard(
                title = "合并摘要",
                subtitle = "应用前将自动生成本地 Pre-Op 安全快照，支持随时撤销"
            ) {
                SummaryRow("自动新增账号", "${localPlan.toAdd.size} 个")
                SummaryRow("与本地完全一致（跳过）", "${localPlan.skippedIdentical.size} 个")
                SummaryRow("待决策冲突项", "${localPlan.localConflicts.size} 个")
            }

            if (session.crossConflicts.isNotEmpty()) {
                Text(
                    text = "多版本间参数差异 (${session.crossConflicts.size})",
                    style = MaterialTheme.typography.titleMedium,
                    color = colors.textPrimary
                )
                session.crossConflicts.forEach { conflict ->
                    val selectedAcc = crossSelections[conflict.identity] ?: conflict.variants.first().account
                    CrossVersionConflictCard(
                        conflict = conflict,
                        selectedAccount = selectedAcc,
                        currentSecondsState = currentSecondsState,
                        revealSecrets = revealSecrets,
                        onSelectVariant = { chosen -> crossSelections[conflict.identity] = chosen }
                    )
                }
            }

            if (localPlan.localConflicts.isNotEmpty()) {
                Text(
                    text = "本地与远端对比 (${localPlan.localConflicts.size})",
                    style = MaterialTheme.typography.titleMedium,
                    color = colors.textPrimary
                )
                localPlan.localConflicts.forEach { conflict ->
                    LocalConflictSideBySideCard(
                        conflict = conflict,
                        choice = localChoices[conflict.identity] ?: PullMergePlanner.LocalConflictChoice.USE_REMOTE,
                        currentSecondsState = currentSecondsState,
                        revealSecrets = revealSecrets,
                        onChoiceChange = { localChoices[conflict.identity] = it }
                    )
                }
            }

            if (localPlan.previouslyDeleted.isNotEmpty()) {
                SectionCard(
                    title = "存在删除记录的账号 (${localPlan.previouslyDeleted.size})",
                    subtitle = "本机或其他设备曾删除这些账号。勾选可保留或恢复，未勾选的本机副本将移除。"
                ) {
                    localPlan.previouslyDeleted.forEach { acc ->
                        val checked = restoreSelections[acc.id] == true
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = colors.surfaceContainer,
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { restoreSelections[acc.id] = !checked }
                        ) {
                            Row(
                                modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Checkbox(
                                    checked = checked,
                                    onCheckedChange = { restoreSelections[acc.id] = it }
                                )
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(
                                        text = acc.issuer.ifBlank { "未知服务" },
                                        style = MaterialTheme.typography.titleSmall,
                                        color = colors.textPrimary
                                    )
                                    Text(
                                        text = acc.name.ifBlank { "默认账号" },
                                        style = MaterialTheme.typography.bodySmall,
                                        color = colors.textSecondary
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (showRevealPinSheet && onVerifyFallbackPin != null) {
        PassphraseInputSheet(
            title = ReAuthAction.REVEAL_CONFLICT_SECRETS.promptTitle,
            subtitle = "请输入安全 PIN 码后方可展开密钥明文对比",
            mode = SecretInputMode.NUMERIC_PIN,
            minLength = AuthSecurityPreferences.MIN_PIN_LENGTH,
            pinAttemptLimiter = pinAttemptLimiter,
            isBusy = revealPinBusy,
            errorMessage = revealPinError,
            onDismiss = { showRevealPinSheet = false; revealPinError = null },
            onSubmit = { pinChars ->
                revealPinBusy = true
                revealPinError = null
                scope.launch {
                    val ok = try {
                        onVerifyFallbackPin(pinChars)
                    } finally {
                        Arrays.fill(pinChars, '\u0000')
                    }
                    revealPinBusy = false
                    if (ok) {
                        showRevealPinSheet = false
                        revealSecrets = true
                    } else {
                        revealPinError = "PIN 码校验失败，请重试"
                    }
                }
            }
        )
    }
}

@Composable
private fun SummaryRow(label: String, value: String) {
    val colors = LocalZeroTrustColors.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Text(text = label, style = MaterialTheme.typography.bodyMedium, color = colors.textSecondary)
        Text(text = value, style = MaterialTheme.typography.titleSmall, color = colors.textPrimary)
    }
}
