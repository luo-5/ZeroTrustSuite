package net.zerotrust.authenticator.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import net.zerotrust.authenticator.TotpAccount
import net.zerotrust.crypto.NfcShamirCodec
import net.zerotrust.crypto.PinAttemptLimiter
import net.zerotrust.crypto.SyncKeyStore
import net.zerotrust.ui.nfc.NfcColdBackupWizardScreen
import net.zerotrust.ui.theme.LocalZeroTrustColors

internal enum class AuthNfcMode {
    SHAMIR_WIZARD,
    COMPACT_VAULT
}

@Composable
fun AuthNfcScreen(
    activity: FragmentActivity,
    accounts: List<TotpAccount>,
    syncKeyStore: SyncKeyStore,
    hasPinFallback: Boolean,
    pinAttemptLimiter: PinAttemptLimiter? = null,
    onVerifyFallbackPin: suspend (CharArray) -> Boolean,
    onBack: () -> Unit,
    onSyncKeyRestored: () -> Unit,
    onCompactVaultAccountsRestored: (List<TotpAccount>) -> Unit
) {
    var mode by remember { mutableStateOf(AuthNfcMode.SHAMIR_WIZARD) }

    when (mode) {
        AuthNfcMode.SHAMIR_WIZARD -> {
            NfcColdBackupWizardScreen(
                activity = activity,
                appScope = NfcShamirCodec.AppScope.AUTH,
                syncKeyStore = syncKeyStore,
                hasPinFallback = hasPinFallback,
                pinAttemptLimiter = pinAttemptLimiter,
                onVerifyFallbackPin = onVerifyFallbackPin,
                onBack = onBack,
                onSyncKeyRestored = onSyncKeyRestored,
                topHeaderContent = {
                    AuthNfcModeBar(selected = mode, onSelect = { mode = it })
                }
            )
        }
        AuthNfcMode.COMPACT_VAULT -> {
            CompactVaultNfcScreen(
                activity = activity,
                accounts = accounts,
                syncKeyStore = syncKeyStore,
                hasPinFallback = hasPinFallback,
                pinAttemptLimiter = pinAttemptLimiter,
                onVerifyFallbackPin = onVerifyFallbackPin,
                onSwitchToShamir = { mode = AuthNfcMode.SHAMIR_WIZARD },
                onBack = onBack,
                onAccountsRestored = onCompactVaultAccountsRestored
            )
        }
    }
}

@Composable
internal fun AuthNfcModeBar(
    selected: AuthNfcMode,
    onSelect: (AuthNfcMode) -> Unit
) {
    val colors = LocalZeroTrustColors.current
    Surface(color = colors.surfaceContainerLow) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 8.dp),
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            FilterChip(
                selected = selected == AuthNfcMode.SHAMIR_WIZARD,
                onClick = { onSelect(AuthNfcMode.SHAMIR_WIZARD) },
                label = { Text("Shamir 密钥分片向导") },
                modifier = Modifier.weight(1f)
            )
            FilterChip(
                selected = selected == AuthNfcMode.COMPACT_VAULT,
                onClick = { onSelect(AuthNfcMode.COMPACT_VAULT) },
                label = { Text("离线 2FA 紧凑冷备卡") },
                modifier = Modifier.weight(1f)
            )
        }
    }
}
