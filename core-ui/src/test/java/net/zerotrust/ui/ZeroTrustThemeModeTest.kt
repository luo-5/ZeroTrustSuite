package net.zerotrust.ui

import androidx.compose.ui.graphics.Color
import net.zerotrust.ui.theme.BrandVariant
import net.zerotrust.ui.theme.MonospaceTabularStyle
import net.zerotrust.ui.theme.ResolvedSurfaceStyle
import net.zerotrust.ui.theme.ZeroTrustThemeMode
import net.zerotrust.ui.theme.resolveZeroTrustColors
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ZeroTrustThemeModeTest {

    @Test
    fun themeMode_fromIdPreservesNotesPreferencesCompatibility() {
        assertEquals(ZeroTrustThemeMode.LIGHT, ZeroTrustThemeMode.fromId("LIGHT"))
        assertEquals(ZeroTrustThemeMode.LIGHT, ZeroTrustThemeMode.fromId("light"))
        assertEquals(ZeroTrustThemeMode.PAPER, ZeroTrustThemeMode.fromId("  paper "))
        assertEquals(ZeroTrustThemeMode.DARK, ZeroTrustThemeMode.fromId("DARK"))
        assertEquals(ZeroTrustThemeMode.SYSTEM, ZeroTrustThemeMode.fromId("SYSTEM"))

        assertEquals(ZeroTrustThemeMode.SYSTEM, ZeroTrustThemeMode.fromId(null))
        assertEquals(ZeroTrustThemeMode.SYSTEM, ZeroTrustThemeMode.fromId(""))
        assertEquals(ZeroTrustThemeMode.SYSTEM, ZeroTrustThemeMode.fromId("UNKNOWN_MODE"))
        assertEquals(
            ZeroTrustThemeMode.LIGHT,
            ZeroTrustThemeMode.fromId(null, defaultMode = ZeroTrustThemeMode.LIGHT)
        )
    }

    @Test
    fun themeMode_nextModeCyclesThroughAllFourModes() {
        val start = ZeroTrustThemeMode.SYSTEM
        val second = start.nextMode()
        val third = second.nextMode()
        val fourth = third.nextMode()
        val backToStart = fourth.nextMode()

        assertEquals(ZeroTrustThemeMode.LIGHT, second)
        assertEquals(ZeroTrustThemeMode.PAPER, third)
        assertEquals(ZeroTrustThemeMode.DARK, fourth)
        assertEquals(ZeroTrustThemeMode.SYSTEM, backToStart)
    }

    @Test
    fun resolveZeroTrustColors_avoidsLegacyNeonCyanAndPureBlack() {
        val forbiddenNeonCyan = Color(0xFF00E5FF)
        val forbiddenPureBlack = Color(0xFF121212)

        for (brand in BrandVariant.entries) {
            for (mode in ZeroTrustThemeMode.entries) {
                for (sysDark in listOf(false, true)) {
                    val palette = resolveZeroTrustColors(mode, brand, sysDark)
                    assertNotEquals(
                        "Primary must not use legacy neon cyan for $brand/$mode",
                        forbiddenNeonCyan,
                        palette.primary
                    )
                    assertNotEquals(
                        "Background must not use legacy #121212 for $brand/$mode",
                        forbiddenPureBlack,
                        palette.background
                    )
                }
            }
        }

        val systemLight = resolveZeroTrustColors(
            ZeroTrustThemeMode.SYSTEM,
            BrandVariant.AUTHENTICATOR,
            systemDark = false
        )
        assertFalse(systemLight.isDark)
        assertEquals(ResolvedSurfaceStyle.LIGHT, systemLight.surfaceStyle)

        val systemDark = resolveZeroTrustColors(
            ZeroTrustThemeMode.SYSTEM,
            BrandVariant.SECURE_NOTES,
            systemDark = true
        )
        assertTrue(systemDark.isDark)
        assertEquals(ResolvedSurfaceStyle.DARK, systemDark.surfaceStyle)

        val paper = resolveZeroTrustColors(
            ZeroTrustThemeMode.PAPER,
            BrandVariant.SECURE_NOTES,
            systemDark = true
        )
        assertFalse(paper.isDark)
        assertEquals(ResolvedSurfaceStyle.PAPER, paper.surfaceStyle)
    }

    @Test
    fun monospaceTabularStyle_enablesTabularNumerals() {
        assertEquals("tnum", MonospaceTabularStyle.fontFeatureSettings)
    }
}
