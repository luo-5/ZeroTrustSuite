package net.zerotrust.crypto

import android.os.Build
import android.view.MotionEvent
import android.view.View
import android.view.Window
import android.view.WindowManager

/**
 * 统一的零信任窗口安全加固工具（供 Activity、Dialog、AlertDialog、ModalBottomSheet 等独立 Window 复用）：
 * - 强制 FLAG_SECURE 防截屏/录屏/多任务缩略图窥屏；
 * - API 31+ 启用 setHideOverlayWindows(true) 屏蔽第三方非系统悬浮窗；
 * - 对 DecorView 启用 filterTouchesWhenObscured、排除 Autofill，API 34+ 标记 accessibilityDataSensitive；
 * - 提供统一的触控遮挡检测（覆盖 API 29+ FLAG_WINDOW_IS_PARTIALLY_OBSCURED 局部遮挡防点击劫持）。
 */
object WindowHardener {

    fun hardenWindow(window: Window?) {
        if (window == null) return
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            try {
                window.setHideOverlayWindows(true)
            } catch (_: Throwable) {
            }
        }
        hardenDecorView(window.decorView)
    }

    fun hardenDecorView(decorView: View?) {
        if (decorView == null) return
        decorView.filterTouchesWhenObscured = true
        decorView.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            decorView.setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES)
        }
    }

    fun isObscuredTouchEvent(event: MotionEvent?): Boolean {
        if (event == null) return false
        val flags = event.flags
        if ((flags and MotionEvent.FLAG_WINDOW_IS_OBSCURED) != 0) {
            return true
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q &&
            (flags and MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED) != 0
        ) {
            return true
        }
        return false
    }
}
