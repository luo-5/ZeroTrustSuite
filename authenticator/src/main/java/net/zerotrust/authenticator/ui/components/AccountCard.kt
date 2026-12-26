package net.zerotrust.authenticator.ui.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.requiredSize
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.MoreHoriz
import androidx.compose.material.icons.rounded.PushPin
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.State
import androidx.compose.runtime.derivedStateOf
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import net.zerotrust.authenticator.OtpType
import net.zerotrust.authenticator.TotpAccount
import net.zerotrust.authenticator.TotpGenerator
import net.zerotrust.ui.theme.CompactMetaMonospaceStyle
import net.zerotrust.ui.theme.LocalZeroTrustColors
import net.zerotrust.ui.theme.TotpCodeDisplayStyle
import java.util.Locale

private val AccountCardShape = RoundedCornerShape(20.dp)

private class LatestCodeHolder {
    var code: String = "------"
}

/**
 * 方案 A 极简单页流账号卡片：
 * - 单击卡片：触觉反馈 + 安全剪贴板复制 + 仅反馈通用提示（绝不泄露明文数字）
 * - 长按卡片或点击右侧更多图标：弹出底部操作面板
 * - 等宽数字 (tnum) 显示验证码，最后 5 秒平滑切换警戒色
 * - 倒计时状态仅在底部 `AccountCodeAndCountdownRow` 叶节点读取，隔离整卡每秒重组
 */
@OptIn(ExperimentalFoundationApi::class)
@Composable
fun AccountCard(
    account: TotpAccount,
    currentSecondsState: State<Long>,
    isMasked: Boolean,
    onCopyCode: (code: String, displayIssuer: String) -> Unit,
    onLongPressActions: () -> Unit,
    onIncrementCounter: () -> Unit
) {
    val colors = LocalZeroTrustColors.current
    val haptic = LocalHapticFeedback.current
    val isHotp = account.otpType == OtpType.HOTP
    val codeHolder = remember(account.id) { LatestCodeHolder() }

    val customParamBadge = remember(account.digits, account.period, account.algorithm, isHotp, account.counter) {
        val parts = mutableListOf<String>()
        if (isHotp) {
            parts.add("HOTP #${account.counter}")
        } else {
            if (account.digits != 6) parts.add("${account.digits}位")
            if (account.period != 30) parts.add("${account.period}s")
        }
        val algoShort = account.algorithm.uppercase(Locale.US).removePrefix("HMAC")
        if (algoShort != "SHA1") parts.add(algoShort)
        parts.joinToString(" · ")
    }

    val displayIssuer = remember(account.issuer, account.name) {
        account.issuer.ifBlank { account.name.ifBlank { "未知服务" } }
    }
    val avatarLetter = remember(displayIssuer) {
        displayIssuer.trim().firstOrNull()?.uppercaseChar()?.toString() ?: "A"
    }

    Surface(
        shape = AccountCardShape,
        color = colors.surfaceContainerLow,
        border = BorderStroke(
            width = 1.dp,
            color = if (account.isPinned) colors.primary.copy(alpha = 0.55f) else colors.outlineVariant.copy(alpha = 0.7f)
        ),
        modifier = Modifier
            .fillMaxWidth()
            .combinedClickable(
                onClick = {
                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                    onCopyCode(codeHolder.code, displayIssuer)
                },
                onLongClick = {
                    haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                    onLongPressActions()
                }
            )
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 14.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .size(34.dp)
                        .background(colors.primaryContainer, CircleShape),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = avatarLetter,
                        style = MaterialTheme.typography.titleSmall,
                        color = colors.onPrimaryContainer
                    )
                }

                Spacer(modifier = Modifier.width(12.dp))

                Column(modifier = Modifier.weight(1f)) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        if (account.isPinned) {
                            Icon(
                                imageVector = Icons.Rounded.PushPin,
                                contentDescription = "已置顶",
                                tint = colors.primary,
                                modifier = Modifier.size(14.dp)
                            )
                        }
                        Text(
                            text = account.issuer.ifBlank { "未知服务" },
                            style = MaterialTheme.typography.titleMedium,
                            color = colors.textPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        if (customParamBadge.isNotEmpty()) {
                            Surface(
                                shape = RoundedCornerShape(6.dp),
                                color = colors.surfaceContainerHigh
                            ) {
                                Text(
                                    text = customParamBadge,
                                    style = CompactMetaMonospaceStyle,
                                    color = colors.textSecondary,
                                    modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp)
                                )
                            }
                        }
                    }
                    Text(
                        text = account.name.ifBlank { "默认账号" },
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.textSecondary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }

                IconButton(
                    onClick = onLongPressActions,
                    modifier = Modifier.size(32.dp)
                ) {
                    Icon(
                        imageVector = Icons.Rounded.MoreHoriz,
                        contentDescription = "账号操作",
                        tint = colors.textMuted,
                        modifier = Modifier.size(20.dp)
                    )
                }
            }

            Spacer(modifier = Modifier.height(10.dp))

            AccountCodeAndCountdownRow(
                account = account,
                currentSecondsState = currentSecondsState,
                isMasked = isMasked,
                isHotp = isHotp,
                codeHolder = codeHolder,
                onIncrementCounter = onIncrementCounter
            )
        }
    }
}

@Composable
private fun AccountCodeAndCountdownRow(
    account: TotpAccount,
    currentSecondsState: State<Long>,
    isMasked: Boolean,
    isHotp: Boolean,
    codeHolder: LatestCodeHolder,
    onIncrementCounter: () -> Unit
) {
    val colors = LocalZeroTrustColors.current

    val timeStep by remember(account.period, isHotp, account.counter, currentSecondsState) {
        derivedStateOf {
            if (isHotp) account.counter else currentSecondsState.value / account.period.coerceAtLeast(1)
        }
    }

    val remainingSeconds by remember(account.period, isHotp, currentSecondsState) {
        derivedStateOf {
            if (isHotp) Int.MAX_VALUE else TotpGenerator.getRemainingSeconds(currentSecondsState.value, account.period)
        }
    }
    val isExpiringSoon = !isHotp && remainingSeconds <= 5

    val code = remember(timeStep, account.secretKey, account.digits, account.algorithm, isHotp, account.counter) {
        try {
            if (isHotp) {
                TotpGenerator.generateForAccount(account)
            } else {
                TotpGenerator.generateTotpForCounter(
                    secretBase32 = account.secretKey,
                    counter = timeStep,
                    digits = account.digits,
                    algorithm = account.algorithm
                )
            }
        } catch (_: Exception) {
            "------"
        }
    }
    codeHolder.code = code

    val isCodeValid = code.isNotEmpty() && code != "------"
    val formattedCode = remember(code, isMasked) { formatOtpCode(code, isMasked) }

    val codeColor by animateColorAsState(
        targetValue = when {
            !isCodeValid && !isMasked -> colors.danger
            isExpiringSoon && !isMasked -> colors.danger
            else -> colors.primary
        },
        animationSpec = tween(durationMillis = 280),
        label = "totp_code_color"
    )

    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = formattedCode,
                style = TotpCodeDisplayStyle,
                color = codeColor,
                maxLines = 1,
                softWrap = false
            )
            if (isExpiringSoon && isCodeValid) {
                val next = remember(timeStep, account, isMasked) {
                    if (isMasked) formatOtpCode(code, true)
                    else TotpGenerator.nextPeriodPreview(account, currentSecondsState.value)
                        ?.let { formatOtpCode(it, false) }
                }
                if (next != null) Text(
                    text = "下一组 $next",
                    style = CompactMetaMonospaceStyle.copy(fontFeatureSettings = "tnum"),
                    color = colors.textSecondary,
                    maxLines = 1
                )
            }
        }

        if (isHotp) {
            IconButton(
                onClick = onIncrementCounter,
                modifier = Modifier.size(36.dp)
            ) {
                Icon(
                    imageVector = Icons.Rounded.Refresh,
                    contentDescription = "下一组 HOTP 验证码",
                    tint = colors.primary
                )
            }
        } else {
            AccountCountdownRing(
                remainingSeconds = remainingSeconds,
                period = account.period
            )
        }
    }
}

@Composable
fun AccountCountdownRing(
    remainingSeconds: Int,
    period: Int
) {
    val colors = LocalZeroTrustColors.current
    val sweepAngle = (remainingSeconds.toFloat() / period.coerceAtLeast(1).toFloat()) * 360f
    val targetRingColor = when {
        remainingSeconds <= 5 -> colors.danger
        remainingSeconds <= 10 -> colors.warning
        else -> colors.primary
    }
    val ringColor by animateColorAsState(
        targetValue = targetRingColor,
        animationSpec = tween(durationMillis = 280),
        label = "countdown_ring_color"
    )

    Box(
        modifier = Modifier.requiredSize(30.dp),
        contentAlignment = Alignment.Center
    ) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val strokePx = 3.dp.toPx()
            drawArc(
                color = colors.surfaceContainerHigh,
                startAngle = 0f,
                sweepAngle = 360f,
                useCenter = false,
                style = Stroke(width = strokePx)
            )
            drawArc(
                color = ringColor,
                startAngle = -90f,
                sweepAngle = sweepAngle,
                useCenter = false,
                style = Stroke(width = strokePx, cap = StrokeCap.Round)
            )
        }
        Text(
            text = "$remainingSeconds",
            style = CompactMetaMonospaceStyle.copy(fontWeight = FontWeight.Bold),
            color = ringColor
        )
    }
}

fun formatOtpCode(raw: String, masked: Boolean): String {
    if (masked) {
        return if (raw.length == 8) "•••• ••••" else "••• •••"
    }
    return when (raw.length) {
        6 -> "${raw.substring(0, 3)} ${raw.substring(3)}"
        8 -> "${raw.substring(0, 4)} ${raw.substring(4)}"
        else -> raw
    }
}
