package org.relay.witness

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.platform.LocalView
import android.app.Activity
import androidx.core.view.WindowCompat
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

val Ink=Color(0xFF142034)
val Cobalt=Color(0xFF244EDB)
val Hero=Color(0xFF14223B)
val HeroMuted=Color(0xFFC0CDE4)
val HeroAction=Color(0xFFDDE6FF)
internal val Light=lightColorScheme(primary=Cobalt,onPrimary=Color.White,primaryContainer=Color(0xFFE8EEFF),onPrimaryContainer=Ink,secondaryContainer=Color(0xFFE8EEFF),onSecondaryContainer=Ink,background=Color(0xFFF5F4F0),onBackground=Ink,surface=Color.White,onSurface=Ink,surfaceVariant=Color(0xFFEBEEF5),onSurfaceVariant=Color(0xFF46536A),outline=Color(0xFF7A8394),outlineVariant=Color(0xFFDFE2E8),error=Color(0xFFB2263A))
internal val Dark=darkColorScheme(primary=Color(0xFFA7BAFF),onPrimary=Color(0xFF14234F),primaryContainer=Color(0xFF263963),onPrimaryContainer=Color(0xFFF4F6FA),secondaryContainer=Color(0xFF263963),onSecondaryContainer=Color(0xFFF4F6FA),background=Color(0xFF101725),onBackground=Color(0xFFF4F6FA),surface=Color(0xFF182234),onSurface=Color(0xFFF4F6FA),surfaceVariant=Color(0xFF243149),onSurfaceVariant=Color(0xFFB9C5D8),outline=Color(0xFF8290A6),outlineVariant=Color(0xFF344259),error=Color(0xFFFF9EAC))
@Composable fun WitnessTheme(appearance:String,content:@Composable ()->Unit) {
    val dark=appearance=="Dark" || (appearance=="System" && isSystemInDarkTheme())
    val view=LocalView.current
    SideEffect {
        (view.context as? Activity)?.let { activity ->
            WindowCompat.getInsetsController(activity.window,view).apply {
                isAppearanceLightStatusBars=!dark
                isAppearanceLightNavigationBars=!dark
            }
        }
    }
    MaterialTheme(colorScheme=if(dark)Dark else Light,typography=Typography(
        headlineLarge=TextStyle(fontSize=34.sp,lineHeight=40.sp,fontWeight=FontWeight.Bold,letterSpacing=(-1).sp),
        headlineMedium=TextStyle(fontSize=27.sp,lineHeight=33.sp,fontWeight=FontWeight.SemiBold,letterSpacing=(-0.5).sp),
        titleLarge=TextStyle(fontSize=20.sp,lineHeight=26.sp,fontWeight=FontWeight.SemiBold),
        titleMedium=TextStyle(fontSize=17.sp,lineHeight=23.sp,fontWeight=FontWeight.SemiBold),
        bodyLarge=TextStyle(fontSize=16.sp,lineHeight=24.sp),
        bodyMedium=TextStyle(fontSize=14.sp,lineHeight=21.sp),
        labelLarge=TextStyle(fontSize=15.sp,lineHeight=21.sp,fontWeight=FontWeight.SemiBold)
    ),content=content)
}
@Composable fun verdictColor(v:Verdict):Color {
    val dark=MaterialTheme.colorScheme.background==Color(0xFF101725)
    return when(v) {
        Verdict.SUPPORTED->if(dark)Color(0xFF8BE0B2) else Color(0xFF166B48)
        Verdict.BLOCKED,Verdict.INVALID->MaterialTheme.colorScheme.error
        Verdict.INCOMPLETE,Verdict.CONFLICTED,Verdict.STALE->if(dark)Color(0xFFFFD28B) else Color(0xFF865000)
        else->MaterialTheme.colorScheme.onSurfaceVariant
    }
}
