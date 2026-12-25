package net.zerotrust.notes

import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import net.zerotrust.crypto.SecureBiometricActivity
import net.zerotrust.notes.ui.NotesRootScreen
import net.zerotrust.notes.ui.NotesViewModel
import net.zerotrust.ui.theme.BrandVariant
import net.zerotrust.ui.theme.LocalZeroTrustColors
import net.zerotrust.ui.theme.ZeroTrustTheme

/**
 * ZeroTrust Secure Notes 主入口 (v3.0)
 * 继承自 SecureBiometricActivity，全局启用 FLAG_SECURE / HIDE_OVERLAY_WINDOWS / Autofill 隔离，
 * 接入 MonotonicAutoLockController 与统一 ZeroTrustTheme。
 */
class MainActivity : SecureBiometricActivity() {

    private val viewModel: NotesViewModel by viewModels()

    override fun onStart() {
        super.onStart()
        viewModel.onAppForegrounded(isChangingConfigurations)
    }

    override fun onStop() {
        super.onStop()
        viewModel.onAppBackgrounded(isChangingConfigurations)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        setContent {
            val uiState by viewModel.uiState.collectAsState()
            ZeroTrustTheme(
                themeMode = uiState.themeMode,
                brand = BrandVariant.SECURE_NOTES
            ) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = LocalZeroTrustColors.current.background
                ) {
                    NotesRootScreen(
                        activity = this,
                        uiState = uiState,
                        viewModel = viewModel
                    )
                }
            }
        }
    }
}
