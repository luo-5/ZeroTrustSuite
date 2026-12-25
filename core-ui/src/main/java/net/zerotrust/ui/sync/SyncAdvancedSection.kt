package net.zerotrust.ui.sync

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material.icons.rounded.Tune
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import net.zerotrust.crypto.HardwareKeyStoreManager
import net.zerotrust.crypto.SyncKeyStore
import net.zerotrust.ui.components.BadgeTone
import net.zerotrust.ui.components.SectionCard
import net.zerotrust.ui.components.SecurityStatusBadge
import net.zerotrust.ui.security.ReAuthAction
import net.zerotrust.ui.theme.LocalZeroTrustColors
import java.util.Arrays

private fun readSyncKeyLengthSafely(syncKeyStore: SyncKeyStore): Int {
    return try {
        val chars = syncKeyStore.getOrCreateKeyChars()
        try {
            chars.size
        } finally {
            Arrays.fill(chars, '\u0000')
        }
    } catch (_: SecurityException) {
        0
    }
}

@Composable
fun SyncAdvancedSection(
    syncKeyStore: SyncKeyStore,
    serverUrl: String,
    defaultServerUrl: String,
    hasRelayAdmissionKey: Boolean,
    isBusy: Boolean,
    onRequestReAuth: (ReAuthAction, () -> Unit) -> Unit,
    onSaveServerUrl: (String) -> Result<String>,
    onResetDefaultServerUrl: () -> String,
    onSaveRelayAdmissionKey: (CharArray?) -> Unit,
    onSyncKeyChanged: () -> Unit
) {
    val colors = LocalZeroTrustColors.current

    var expanded by remember { mutableStateOf(false) }
    var editedUrl by remember(serverUrl) { mutableStateOf(serverUrl) }
    var relayKeyInput by remember { mutableStateOf("") }
    var showRelayKeyPlain by remember { mutableStateOf(false) }

    var keyLength by remember { mutableIntStateOf(0) }
    var keySecurityLevel by remember { mutableStateOf(syncKeyStore.getKeySecurityLevel()) }
    var isKeyRevealed by remember { mutableStateOf(false) }
    var revealedKeyText by remember { mutableStateOf<String?>(null) }
    var customKeyInput by remember { mutableStateOf("") }
    var feedbackMessage by remember { mutableStateOf<String?>(null) }
    var isFeedbackError by remember { mutableStateOf(false) }

    fun wipeTransientSecrets() {
        isKeyRevealed = false
        revealedKeyText = null
        customKeyInput = ""
        relayKeyInput = ""
    }

    fun setFeedback(msg: String, isErr: Boolean) {
        feedbackMessage = msg
        isFeedbackError = isErr
    }

    LaunchedEffect(expanded, syncKeyStore) {
        if (expanded) {
            keyLength = readSyncKeyLengthSafely(syncKeyStore)
            keySecurityLevel = syncKeyStore.getKeySecurityLevel()
        }
    }

    DisposableEffect(Unit) {
        onDispose { wipeTransientSecrets() }
    }

    SectionCard(
        title = "高级设置与密钥管理",
        subtitle = "中继节点、准入密钥、主同步密钥查看与高危轮换",
        icon = Icons.Rounded.Tune,
        headerTrailing = {
            IconButton(
                onClick = {
                    val next = !expanded
                    expanded = next
                    if (!next) wipeTransientSecrets()
                }
            ) {
                Icon(
                    imageVector = if (expanded) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                    contentDescription = if (expanded) "收起高级设置" else "展开高级设置"
                )
            }
        }
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clickable {
                    val next = !expanded
                    expanded = next
                    if (!next) wipeTransientSecrets()
                }
                .padding(vertical = 2.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = if (expanded) "点击收起高级配置" else "展开查看同步密钥与服务器设置",
                style = MaterialTheme.typography.bodySmall,
                color = colors.primary
            )
            SecurityStatusBadge(
                label = when (keySecurityLevel) {
                    HardwareKeyStoreManager.SecurityLevel.STRONGBOX -> "StrongBox 硬件隔离"
                    HardwareKeyStoreManager.SecurityLevel.TEE -> "TEE 硬件隔离"
                    HardwareKeyStoreManager.SecurityLevel.SOFTWARE -> "软件密钥库"
                    HardwareKeyStoreManager.SecurityLevel.UNKNOWN -> "标准加密存储"
                },
                tone = if (keySecurityLevel == HardwareKeyStoreManager.SecurityLevel.SOFTWARE) {
                    BadgeTone.WARNING
                } else {
                    BadgeTone.SUCCESS
                }
            )
        }

        AnimatedVisibility(visible = expanded) {
            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                HorizontalDivider(color = colors.outlineVariant)

                RelayEndpointConfigSection(
                    serverUrl = serverUrl,
                    defaultServerUrl = defaultServerUrl,
                    editedUrl = editedUrl,
                    hasRelayAdmissionKey = hasRelayAdmissionKey,
                    relayKeyInput = relayKeyInput,
                    showRelayKeyPlain = showRelayKeyPlain,
                    isBusy = isBusy,
                    onRequestReAuth = onRequestReAuth,
                    onEditedUrlChange = { editedUrl = it },
                    onRelayKeyInputChange = { relayKeyInput = it },
                    onToggleRelayKeyVisibility = { showRelayKeyPlain = !showRelayKeyPlain },
                    onResetDefaultServerUrl = onResetDefaultServerUrl,
                    onSaveServerUrl = onSaveServerUrl,
                    onSaveRelayAdmissionKey = onSaveRelayAdmissionKey,
                    onFeedback = ::setFeedback
                )

                HorizontalDivider(color = colors.outlineVariant)

                SyncKeyManagementSection(
                    syncKeyStore = syncKeyStore,
                    keyLength = keyLength,
                    isKeyRevealed = isKeyRevealed,
                    revealedKeyText = revealedKeyText,
                    customKeyInput = customKeyInput,
                    isBusy = isBusy,
                    onCustomKeyInputChange = { customKeyInput = it },
                    onRequestReAuth = onRequestReAuth,
                    onKeyRevealed = { text ->
                        revealedKeyText = text
                        isKeyRevealed = true
                    },
                    onKeyHidden = {
                        isKeyRevealed = false
                        revealedKeyText = null
                    },
                    onKeyUpdated = { msg ->
                        keyLength = readSyncKeyLengthSafely(syncKeyStore)
                        keySecurityLevel = syncKeyStore.getKeySecurityLevel()
                        wipeTransientSecrets()
                        setFeedback(msg, false)
                        onSyncKeyChanged()
                    },
                    onError = { err -> setFeedback(err, true) }
                )

                if (!feedbackMessage.isNullOrBlank()) {
                    Text(
                        text = feedbackMessage!!,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (isFeedbackError) colors.danger else colors.success
                    )
                }
            }
        }
    }
}
