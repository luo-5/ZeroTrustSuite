package net.zerotrust.ui.security

import android.view.WindowManager
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ErrorOutline
import androidx.compose.material.icons.rounded.Info
import androidx.compose.material.icons.rounded.Refresh
import androidx.compose.material.icons.rounded.Security
import androidx.compose.material.icons.rounded.VerifiedUser
import androidx.compose.material.icons.rounded.Warning
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import net.zerotrust.crypto.AuditSeverity
import net.zerotrust.crypto.HardwareKeyStoreManager
import net.zerotrust.crypto.RuntimeSecurityAuditor
import net.zerotrust.crypto.SecurityAuditItem
import net.zerotrust.crypto.SyncKeyStore
import net.zerotrust.ui.components.BadgeTone
import net.zerotrust.ui.components.SectionCard
import net.zerotrust.ui.components.SecurityStatusBadge
import net.zerotrust.ui.theme.LocalZeroTrustColors
import java.util.Arrays

@Composable
fun SecurityAuditCard(
    keyStoreManager: HardwareKeyStoreManager? = null,
    syncKeyStore: SyncKeyStore? = null,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val colors = LocalZeroTrustColors.current
    var auditTrigger by remember { mutableIntStateOf(0) }
    var auditItems by remember { mutableStateOf<List<SecurityAuditItem>>(emptyList()) }
    var isAuditing by remember { mutableStateOf(true) }

    LaunchedEffect(context, keyStoreManager, syncKeyStore, auditTrigger) {
        isAuditing = true
        val hasFlagSecure = RuntimeSecurityAuditor.findActivity(context)?.window?.attributes?.flags
            ?.and(WindowManager.LayoutParams.FLAG_SECURE) != 0
        val appContext = context.applicationContext
        val result = withContext(Dispatchers.IO) {
            val syncChars = try {
                syncKeyStore?.getOrCreateKeyChars()
            } catch (_: SecurityException) {
                null
            }
            try {
                RuntimeSecurityAuditor.runAudit(
                    context = appContext,
                    keyStoreManager = keyStoreManager,
                    syncKeyChars = syncChars,
                    hasFlagSecureOverride = hasFlagSecure
                )
            } finally {
                if (syncChars != null) {
                    Arrays.fill(syncChars, '\u0000')
                }
            }
        }
        auditItems = result
        isAuditing = false
    }

    val highestSeverity = remember(auditItems) {
        when {
            auditItems.any { it.severity == AuditSeverity.CRITICAL } -> AuditSeverity.CRITICAL
            auditItems.any { it.severity == AuditSeverity.WARNING } -> AuditSeverity.WARNING
            auditItems.any { it.severity == AuditSeverity.INFO } -> AuditSeverity.INFO
            else -> AuditSeverity.OK
        }
    }

    SectionCard(
        modifier = modifier,
        title = "运行时安全基线审计",
        subtitle = "实时检测硬件密钥、窗口隔离、防篡改与同步密钥强度",
        icon = Icons.Rounded.Security,
        headerTrailing = {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                SecurityStatusBadge(
                    label = if (isAuditing) {
                        "体检中"
                    } else when (highestSeverity) {
                        AuditSeverity.OK -> "基线正常"
                        AuditSeverity.INFO -> "基础就绪"
                        AuditSeverity.WARNING -> "存在提示"
                        AuditSeverity.CRITICAL -> "高风险项"
                    },
                    tone = if (isAuditing) {
                        BadgeTone.INFO
                    } else when (highestSeverity) {
                        AuditSeverity.OK -> BadgeTone.SUCCESS
                        AuditSeverity.INFO -> BadgeTone.INFO
                        AuditSeverity.WARNING -> BadgeTone.WARNING
                        AuditSeverity.CRITICAL -> BadgeTone.DANGER
                    }
                )
                IconButton(
                    enabled = !isAuditing,
                    onClick = { auditTrigger += 1 }
                ) {
                    Icon(
                        imageVector = Icons.Rounded.Refresh,
                        contentDescription = "重新体检"
                    )
                }
            }
        }
    ) {
        if (isAuditing && auditItems.isEmpty()) {
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = colors.surfaceContainer,
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier.padding(12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(16.dp),
                        strokeWidth = 2.dp
                    )
                    Text(
                        text = "正在后台检测硬件安全芯片与运行环境...",
                        style = MaterialTheme.typography.bodySmall,
                        color = colors.textSecondary
                    )
                }
            }
        } else {
            auditItems.forEach { item ->
                AuditItemRow(item = item, colors = colors)
            }
        }
    }
}

@Composable
private fun AuditItemRow(
    item: SecurityAuditItem,
    colors: net.zerotrust.ui.theme.ZeroTrustSemanticColors
) {
    val (bg, fg, icon) = when (item.severity) {
        AuditSeverity.OK -> Triple(colors.surfaceContainer, colors.success, Icons.Rounded.VerifiedUser)
        AuditSeverity.INFO -> Triple(colors.surfaceContainer, colors.primary, Icons.Rounded.Info)
        AuditSeverity.WARNING -> Triple(colors.warningContainer, colors.onWarningContainer, Icons.Rounded.Warning)
        AuditSeverity.CRITICAL -> Triple(colors.dangerContainer, colors.onDangerContainer, Icons.Rounded.ErrorOutline)
    }

    Surface(
        shape = RoundedCornerShape(14.dp),
        color = bg,
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.Top,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Icon(
                imageVector = icon,
                contentDescription = null,
                tint = fg,
                modifier = Modifier.size(18.dp)
            )
            Column(
                modifier = Modifier.weight(1f),
                verticalArrangement = Arrangement.spacedBy(2.dp)
            ) {
                Text(
                    text = item.title,
                    style = MaterialTheme.typography.titleSmall,
                    color = if (item.severity == AuditSeverity.WARNING || item.severity == AuditSeverity.CRITICAL) {
                        fg
                    } else {
                        colors.textPrimary
                    }
                )
                Text(
                    text = item.summary,
                    style = MaterialTheme.typography.bodySmall,
                    color = if (item.severity == AuditSeverity.WARNING || item.severity == AuditSeverity.CRITICAL) {
                        fg
                    } else {
                        colors.textSecondary
                    }
                )
            }
        }
    }
}
