package org.relay.witness
import androidx.compose.ui.graphics.Color
import org.junit.Assert.assertTrue
import org.junit.Test
class DesignContrastTest {
    @Test fun normalTextAndStatusTokensMeetAaOnTheirActualSurfaces() {
        for(s in listOf(Light,Dark)) {
            val pairs=listOf(s.onSurface to s.surface,s.onSurfaceVariant to s.surfaceVariant,s.onBackground to s.background,s.onPrimary to s.primary,s.onPrimaryContainer to s.primaryContainer,s.error to s.surface)
            for((fg,bg) in pairs) assertTrue("Text contrast ${contrastRatio(fg,bg)}",contrastRatio(fg,bg)>=4.5)
        }
        for(fg in listOf(Color.White,HeroMuted,HeroAction))assertTrue(contrastRatio(fg,Hero)>=4.5)
        for(fg in listOf(Color(0xFF166B48),Color(0xFF865000)))assertTrue(contrastRatio(fg,Light.surface)>=4.5)
        for(fg in listOf(Color(0xFF8BE0B2),Color(0xFFFFD28B)))assertTrue(contrastRatio(fg,Dark.surface)>=4.5)
    }
}
