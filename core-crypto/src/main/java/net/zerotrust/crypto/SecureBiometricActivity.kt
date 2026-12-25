package net.zerotrust.crypto

import android.os.Bundle
import android.view.MotionEvent
import androidx.fragment.app.FragmentActivity

/**
 * 零信任生物识别基础 Activity (Zero-Trust Biometric Hardened Activity)
 * 继承自 FragmentActivity，专供需要 BiometricPrompt 生物硬件认证的模块使用。
 * - 委托 WindowHardener 统一启用 FLAG_SECURE、API 31+ setHideOverlayWindows(true)、
 *   filterTouchesWhenObscured、Autofill 排除与 API 34+ accessibilityDataSensitive；
 * - 覆写 dispatchTouchEvent 拦截 API 29+ FLAG_WINDOW_IS_PARTIALLY_OBSCURED 局部覆盖点击劫持。
 */
abstract class SecureBiometricActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        WindowHardener.hardenWindow(window)
    }

    override fun onContentChanged() {
        super.onContentChanged()
        WindowHardener.hardenDecorView(window?.decorView)
    }

    override fun dispatchTouchEvent(ev: MotionEvent?): Boolean {
        if (WindowHardener.isObscuredTouchEvent(ev)) {
            return true
        }
        return super.dispatchTouchEvent(ev)
    }

    override fun onResume() {
        super.onResume()
        SecureClipboard.flushPendingWipeIfMatching(this)
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) {
            SecureClipboard.flushPendingWipeIfMatching(this)
        }
    }
}
