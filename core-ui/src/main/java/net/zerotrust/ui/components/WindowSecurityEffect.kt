package net.zerotrust.ui.components

import android.app.Activity
import android.content.ContextWrapper
import android.view.ViewParent
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.window.DialogWindowProvider
import net.zerotrust.crypto.WindowHardener

/**
 * 为当前 Composable 所在的宿主 Window 及独立 Dialog / ModalBottomSheet Window 统一施加零信任窗口加固：
 * FLAG_SECURE、API 31+ 屏蔽悬浮窗、触控防遮挡、排除 Autofill 与 API 34+ 无障碍敏感标记。
 */
@Composable
fun HardenSensitiveWindow() {
    val view = LocalView.current
    if (view.isInEditMode) return

    SideEffect {
        var cur: ViewParent? = view.parent
        while (cur != null) {
            if (cur is DialogWindowProvider) {
                WindowHardener.hardenWindow(cur.window)
            }
            cur = cur.parent
        }

        var ctx = view.context
        while (ctx is ContextWrapper) {
            if (ctx is Activity) {
                WindowHardener.hardenWindow(ctx.window)
                break
            }
            ctx = ctx.baseContext
        }

        WindowHardener.hardenDecorView(view.rootView)
        WindowHardener.hardenDecorView(view)
    }
}
