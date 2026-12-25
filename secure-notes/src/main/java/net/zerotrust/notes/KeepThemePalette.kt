package net.zerotrust.notes

import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import net.zerotrust.ui.theme.LocalZeroTrustColors
import net.zerotrust.ui.theme.ResolvedSurfaceStyle

enum class ResolvedThemeStyle {
    LIGHT, DARK, PAPER
}

/**
 * 便签卡片与 Markdown 渲染语义配色面板
 */
@Immutable
data class KeepSemanticPalette(
    val style: ResolvedThemeStyle,
    val isDark: Boolean,
    val background: Color,
    val surface: Color,
    val surfaceVariant: Color,
    val searchBarBg: Color,
    val bottomBarBg: Color,
    val drawerBg: Color,
    val fabBg: Color,
    val fabContent: Color,
    val primary: Color,
    val primaryContainer: Color,
    val onPrimaryContainer: Color,
    val textPrimary: Color,
    val textSecondary: Color,
    val textMuted: Color,
    val cardDefaultBg: Color,
    val cardDefaultBorder: Color,
    val cardPinnedBorder: Color,
    val cardSelectedBorder: Color,
    val chipBg: Color,
    val chipText: Color,
    val divider: Color,
    val danger: Color,
    val success: Color,
    val warning: Color
)

val LightKeepPalette = KeepSemanticPalette(
    style = ResolvedThemeStyle.LIGHT,
    isDark = false,
    background = Color(0xFFFFFFFF),
    surface = Color(0xFFFFFFFF),
    surfaceVariant = Color(0xFFF1F4F9),
    searchBarBg = Color(0xFFEEF2F8),
    bottomBarBg = Color(0xFFF3F6FC),
    drawerBg = Color(0xFFFFFFFF),
    fabBg = Color(0xFFD3E3FD),
    fabContent = Color(0xFF041E49),
    primary = Color(0xFF0B57D0),
    primaryContainer = Color(0xFFD3E3FD),
    onPrimaryContainer = Color(0xFF041E49),
    textPrimary = Color(0xFF1F1F1F),
    textSecondary = Color(0xFF444746),
    textMuted = Color(0xFF747775),
    cardDefaultBg = Color(0xFFFFFFFF),
    cardDefaultBorder = Color(0xFFDADCE0),
    cardPinnedBorder = Color(0xFF9AA0A6),
    cardSelectedBorder = Color(0xFF0B57D0),
    chipBg = Color(0x14000000),
    chipText = Color(0xFF3C4043),
    divider = Color(0xFFE0E2E0),
    danger = Color(0xFFB3261E),
    success = Color(0xFF146C2E),
    warning = Color(0xFFB06000)
)

val PaperKeepPalette = KeepSemanticPalette(
    style = ResolvedThemeStyle.PAPER,
    isDark = false,
    background = Color(0xFFFAF6EE),
    surface = Color(0xFFFFFDF8),
    surfaceVariant = Color(0xFFEDE5D5),
    searchBarBg = Color(0xFFEFE9DC),
    bottomBarBg = Color(0xFFF3EDE0),
    drawerBg = Color(0xFFFBF7EE),
    fabBg = Color(0xFFF5D8C8),
    fabContent = Color(0xFF4A1B09),
    primary = Color(0xFFB8542C),
    primaryContainer = Color(0xFFF5D8C8),
    onPrimaryContainer = Color(0xFF4A1B09),
    textPrimary = Color(0xFF2B241E),
    textSecondary = Color(0xFF594F45),
    textMuted = Color(0xFF877A6E),
    cardDefaultBg = Color(0xFFFFFDF9),
    cardDefaultBorder = Color(0xFFDCD2BE),
    cardPinnedBorder = Color(0xFFB5A68E),
    cardSelectedBorder = Color(0xFFB8542C),
    chipBg = Color(0x142B241E),
    chipText = Color(0xFF3A312A),
    divider = Color(0xFFE2D9C5),
    danger = Color(0xFFB82E25),
    success = Color(0xFF236B38),
    warning = Color(0xFFA65E08)
)

val DarkKeepPalette = KeepSemanticPalette(
    style = ResolvedThemeStyle.DARK,
    isDark = true,
    background = Color(0xFF131314),
    surface = Color(0xFF1E1F20),
    surfaceVariant = Color(0xFF282A2C),
    searchBarBg = Color(0xFF282A2C),
    bottomBarBg = Color(0xFF1E1F20),
    drawerBg = Color(0xFF1E1F20),
    fabBg = Color(0xFF0842A0),
    fabContent = Color(0xFFD3E3FD),
    primary = Color(0xFFA8C7FA),
    primaryContainer = Color(0xFF0842A0),
    onPrimaryContainer = Color(0xFFD3E3FD),
    textPrimary = Color(0xFFE3E3E3),
    textSecondary = Color(0xFFC4C7C5),
    textMuted = Color(0xFF8E918F),
    cardDefaultBg = Color(0xFF131314),
    cardDefaultBorder = Color(0xFF444746),
    cardPinnedBorder = Color(0xFF8E918F),
    cardSelectedBorder = Color(0xFFA8C7FA),
    chipBg = Color(0x1FFFFFFF),
    chipText = Color(0xFFE3E3E3),
    divider = Color(0xFF333538),
    danger = Color(0xFFFF897D),
    success = Color(0xFF6DD58C),
    warning = Color(0xFFFFB951)
)

/**
 * 12 种便签卡片配色（支持浅色 / 护眼纸 / 暗夜三态解析）
 */
enum class KeepNoteColor(
    val key: String,
    val label: String,
    val lightBg: Color,
    val lightBorder: Color,
    val paperBg: Color,
    val paperBorder: Color,
    val darkBg: Color,
    val darkBorder: Color
) {
    DEFAULT(
        key = "DEFAULT", label = "默认",
        lightBg = Color(0xFFFFFFFF), lightBorder = Color(0xFFDADCE0),
        paperBg = Color(0xFFFFFDF9), paperBorder = Color(0xFFDCD2BE),
        darkBg = Color(0xFF131314), darkBorder = Color(0xFF444746)
    ),
    CORAL(
        key = "CORAL", label = "珊瑚红",
        lightBg = Color(0xFFFAAFA8), lightBorder = Color(0xFFFAAFA8),
        paperBg = Color(0xFFF6C5BE), paperBorder = Color(0xFFF6C5BE),
        darkBg = Color(0xFF77172E), darkBorder = Color(0xFF77172E)
    ),
    PEACH(
        key = "PEACH", label = "蜜桃橙",
        lightBg = Color(0xFFF39F76), lightBorder = Color(0xFFF39F76),
        paperBg = Color(0xFFF5CEB0), paperBorder = Color(0xFFF5CEB0),
        darkBg = Color(0xFF692B17), darkBorder = Color(0xFF692B17)
    ),
    SAND(
        key = "SAND", label = "流沙黄",
        lightBg = Color(0xFFFFF8B8), lightBorder = Color(0xFFFFF8B8),
        paperBg = Color(0xFFF9EBB2), paperBorder = Color(0xFFF9EBB2),
        darkBg = Color(0xFF7C4A03), darkBorder = Color(0xFF7C4A03)
    ),
    MINT(
        key = "MINT", label = "薄荷绿",
        lightBg = Color(0xFFE2F6D3), lightBorder = Color(0xFFE2F6D3),
        paperBg = Color(0xFFDCEFD0), paperBorder = Color(0xFFDCEFD0),
        darkBg = Color(0xFF264D3B), darkBorder = Color(0xFF264D3B)
    ),
    SAGE(
        key = "SAGE", label = "鼠尾草",
        lightBg = Color(0xFFB4DDD3), lightBorder = Color(0xFFB4DDD3),
        paperBg = Color(0xFFC2E2DA), paperBorder = Color(0xFFC2E2DA),
        darkBg = Color(0xFF0C625D), darkBorder = Color(0xFF0C625D)
    ),
    FOG(
        key = "FOG", label = "雾霭蓝",
        lightBg = Color(0xFFD4E4ED), lightBorder = Color(0xFFD4E4ED),
        paperBg = Color(0xFFCFE0E9), paperBorder = Color(0xFFCFE0E9),
        darkBg = Color(0xFF256377), darkBorder = Color(0xFF256377)
    ),
    STORM(
        key = "STORM", label = "深海蓝",
        lightBg = Color(0xFFAECCDC), lightBorder = Color(0xFFAECCDC),
        paperBg = Color(0xFFBDD3E0), paperBorder = Color(0xFFBDD3E0),
        darkBg = Color(0xFF284255), darkBorder = Color(0xFF284255)
    ),
    DUSK(
        key = "DUSK", label = "暮光紫",
        lightBg = Color(0xFFD3BFDB), lightBorder = Color(0xFFD3BFDB),
        paperBg = Color(0xFFD8C7E0), paperBorder = Color(0xFFD8C7E0),
        darkBg = Color(0xFF472E5B), darkBorder = Color(0xFF472E5B)
    ),
    BLOSSOM(
        key = "BLOSSOM", label = "樱花粉",
        lightBg = Color(0xFFF6E2DD), lightBorder = Color(0xFFF6E2DD),
        paperBg = Color(0xFFF2D9D5), paperBorder = Color(0xFFF2D9D5),
        darkBg = Color(0xFF6C394F), darkBorder = Color(0xFF6C394F)
    ),
    CLAY(
        key = "CLAY", label = "陶土棕",
        lightBg = Color(0xFFE9E3D4), lightBorder = Color(0xFFE9E3D4),
        paperBg = Color(0xFFE5DEC9), paperBorder = Color(0xFFE5DEC9),
        darkBg = Color(0xFF4B443A), darkBorder = Color(0xFF4B443A)
    ),
    CHALK(
        key = "CHALK", label = "岩石灰",
        lightBg = Color(0xFFEFEFF1), lightBorder = Color(0xFFEFEFF1),
        paperBg = Color(0xFFE8E6E1), paperBorder = Color(0xFFE8E6E1),
        darkBg = Color(0xFF232427), darkBorder = Color(0xFF232427)
    );

    fun resolveBackground(palette: KeepSemanticPalette): Color = when (palette.style) {
        ResolvedThemeStyle.LIGHT -> lightBg
        ResolvedThemeStyle.PAPER -> paperBg
        ResolvedThemeStyle.DARK -> darkBg
    }

    fun resolveBorder(palette: KeepSemanticPalette, isPinned: Boolean, isSelected: Boolean): Color {
        if (isSelected) return palette.cardSelectedBorder
        return when (palette.style) {
            ResolvedThemeStyle.LIGHT -> lightBorder
            ResolvedThemeStyle.PAPER -> paperBorder
            ResolvedThemeStyle.DARK -> darkBorder
        }
    }

    companion object {
        fun fromKey(key: String?): KeepNoteColor {
            return entries.find { it.key.equals(key, ignoreCase = true) } ?: DEFAULT
        }
    }
}

val LocalKeepPalette = staticCompositionLocalOf { LightKeepPalette }

@Composable
fun currentKeepPalette(): KeepSemanticPalette {
    return when (LocalZeroTrustColors.current.surfaceStyle) {
        ResolvedSurfaceStyle.LIGHT -> LightKeepPalette
        ResolvedSurfaceStyle.PAPER -> PaperKeepPalette
        ResolvedSurfaceStyle.DARK -> DarkKeepPalette
    }
}
