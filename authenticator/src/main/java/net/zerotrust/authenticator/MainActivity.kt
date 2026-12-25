package net.zerotrust.authenticator

import android.content.Intent
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import net.zerotrust.authenticator.ui.AuthenticatorScreen
import net.zerotrust.authenticator.ui.AuthenticatorViewModel
import net.zerotrust.crypto.SecureBiometricActivity
import net.zerotrust.ui.theme.BrandVariant
import net.zerotrust.ui.theme.LocalZeroTrustColors
import net.zerotrust.ui.theme.ZeroTrustTheme

/**
 * ZeroTrust 2FA 身份验证器主入口 (v3.0)
 * 继承自 SecureBiometricActivity：
 * 1. 全局生效 FLAG_SECURE 防截屏/防录屏、API 31+ 防悬浮窗遮挡、Autofill 隔离；
 * 2. 接入 MonotonicAutoLockController 单调时钟防篡改后台锁定；
 * 3. 接入统一 ZeroTrustTheme (LIGHT / PAPER / DARK / SYSTEM)。
 */
class MainActivity : SecureBiometricActivity() {

    private val viewModel: AuthenticatorViewModel by viewModels()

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
        handleIncomingIntent(intent)

        setContent {
            val uiState by viewModel.uiState.collectAsState()
            ZeroTrustTheme(
                themeMode = uiState.themeMode,
                brand = BrandVariant.AUTHENTICATOR
            ) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = LocalZeroTrustColors.current.background
                ) {
                    AuthenticatorScreen(
                        activity = this,
                        uiState = uiState,
                        viewModel = viewModel
                    )
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIncomingIntent(intent)
    }

    private fun handleIncomingIntent(intent: Intent?) {
        val uri = intent?.dataString
        if (!uri.isNullOrBlank()) {
            val parsedList = OtpUriParser.parseBatch(uri)
            if (parsedList.isNotEmpty()) {
                viewModel.enqueuePendingIntentImport(parsedList)
            }
            intent.data = null
        }
    }
}
