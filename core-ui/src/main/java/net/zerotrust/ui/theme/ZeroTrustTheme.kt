package net.zerotrust.ui.theme

import android.app.Activity
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.core.view.WindowCompat

/**
 * 全局统一 4 模式外观主题（与 NotesPreferences 持久化 ID 100% 兼容）
 */
enum class ZeroTrustThemeMode(
    val id: String,
    val label: String,
    val shortLabel: String
) {
    LIGHT("LIGHT", "纯净浅色", "浅色"),
    PAPER("PAPER", "暖阳护眼", "护眼"),
    DARK("DARK", "深邃暗夜", "暗夜"),
    SYSTEM("SYSTEM", "跟随系统", "系统");

    fun nextMode(): ZeroTrustThemeMode {
        return when (this) {
            SYSTEM -> LIGHT
            LIGHT -> PAPER
            PAPER -> DARK
            DARK -> SYSTEM
        }
    }

    companion object {
        fun fromId(
            id: String?,
            defaultMode: ZeroTrustThemeMode = SYSTEM
        ): ZeroTrustThemeMode {
            val clean = id?.trim()
            if (clean.isNullOrEmpty()) return defaultMode
            return entries.firstOrNull { it.id.equals(clean, ignoreCase = true) } ?: defaultMode
        }
    }
}

/**
 * 双端应用品牌色系变体
 */
enum class BrandVariant {
    AUTHENTICATOR,
    SECURE_NOTES
}

enum class ResolvedSurfaceStyle {
    LIGHT,
    PAPER,
    DARK
}

@Immutable
data class ZeroTrustSemanticColors(
    val brand: BrandVariant,
    val surfaceStyle: ResolvedSurfaceStyle,
    val isDark: Boolean,
    val background: Color,
    val surface: Color,
    val surfaceContainerLow: Color,
    val surfaceContainer: Color,
    val surfaceContainerHigh: Color,
    val primary: Color,
    val onPrimary: Color,
    val primaryContainer: Color,
    val onPrimaryContainer: Color,
    val secondary: Color,
    val secondaryContainer: Color,
    val onSecondaryContainer: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val textMuted: Color,
    val outline: Color,
    val outlineVariant: Color,
    val success: Color,
    val successContainer: Color,
    val onSuccessContainer: Color,
    val warning: Color,
    val warningContainer: Color,
    val onWarningContainer: Color,
    val danger: Color,
    val dangerContainer: Color,
    val onDangerContainer: Color
)

fun resolveZeroTrustColors(
    themeMode: ZeroTrustThemeMode,
    brand: BrandVariant,
    systemDark: Boolean
): ZeroTrustSemanticColors {
    val surfaceStyle = when (themeMode) {
        ZeroTrustThemeMode.LIGHT -> ResolvedSurfaceStyle.LIGHT
        ZeroTrustThemeMode.PAPER -> ResolvedSurfaceStyle.PAPER
        ZeroTrustThemeMode.DARK -> ResolvedSurfaceStyle.DARK
        ZeroTrustThemeMode.SYSTEM -> if (systemDark) ResolvedSurfaceStyle.DARK else ResolvedSurfaceStyle.LIGHT
    }
    return when (brand) {
        BrandVariant.AUTHENTICATOR -> authenticatorPalette(surfaceStyle)
        BrandVariant.SECURE_NOTES -> secureNotesPalette(surfaceStyle)
    }
}

val LocalZeroTrustColors = staticCompositionLocalOf {
    resolveZeroTrustColors(
        themeMode = ZeroTrustThemeMode.LIGHT,
        brand = BrandVariant.AUTHENTICATOR,
        systemDark = false
    )
}

@Composable
fun ZeroTrustTheme(
    themeMode: ZeroTrustThemeMode = ZeroTrustThemeMode.SYSTEM,
    brand: BrandVariant = BrandVariant.AUTHENTICATOR,
    content: @Composable () -> Unit
) {
    val systemDark = isSystemInDarkTheme()
    val colors = remember(themeMode, brand, systemDark) {
        resolveZeroTrustColors(themeMode = themeMode, brand = brand, systemDark = systemDark)
    }
    val view = LocalView.current
    if (!view.isInEditMode) {
        LaunchedEffect(view, colors.isDark) {
            val window = (view.context as? Activity)?.window ?: return@LaunchedEffect
            val controller = WindowCompat.getInsetsController(window, view)
            controller.isAppearanceLightStatusBars = !colors.isDark
            controller.isAppearanceLightNavigationBars = !colors.isDark
        }
    }

    val colorScheme = remember(colors) {
        if (colors.isDark) {
            darkColorScheme(
                primary = colors.primary,
                onPrimary = colors.onPrimary,
                primaryContainer = colors.primaryContainer,
                onPrimaryContainer = colors.onPrimaryContainer,
                secondary = colors.secondary,
                secondaryContainer = colors.secondaryContainer,
                onSecondaryContainer = colors.onSecondaryContainer,
                background = colors.background,
                surface = colors.surface,
                surfaceVariant = colors.surfaceContainer,
                surfaceContainerLow = colors.surfaceContainerLow,
                surfaceContainer = colors.surfaceContainer,
                surfaceContainerHigh = colors.surfaceContainerHigh,
                onBackground = colors.textPrimary,
                onSurface = colors.textPrimary,
                onSurfaceVariant = colors.textSecondary,
                outline = colors.outline,
                outlineVariant = colors.outlineVariant,
                error = colors.danger,
                errorContainer = colors.dangerContainer,
                onErrorContainer = colors.onDangerContainer
            )
        } else {
            lightColorScheme(
                primary = colors.primary,
                onPrimary = colors.onPrimary,
                primaryContainer = colors.primaryContainer,
                onPrimaryContainer = colors.onPrimaryContainer,
                secondary = colors.secondary,
                secondaryContainer = colors.secondaryContainer,
                onSecondaryContainer = colors.onSecondaryContainer,
                background = colors.background,
                surface = colors.surface,
                surfaceVariant = colors.surfaceContainer,
                surfaceContainerLow = colors.surfaceContainerLow,
                surfaceContainer = colors.surfaceContainer,
                surfaceContainerHigh = colors.surfaceContainerHigh,
                onBackground = colors.textPrimary,
                onSurface = colors.textPrimary,
                onSurfaceVariant = colors.textSecondary,
                outline = colors.outline,
                outlineVariant = colors.outlineVariant,
                error = colors.danger,
                errorContainer = colors.dangerContainer,
                onErrorContainer = colors.onDangerContainer
            )
        }
    }

    CompositionLocalProvider(LocalZeroTrustColors provides colors) {
        MaterialTheme(
            colorScheme = colorScheme,
            typography = ZeroTrustTypography,
            content = content
        )
    }
}
