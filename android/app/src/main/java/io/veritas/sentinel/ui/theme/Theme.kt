package io.veritas.sentinel.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.veritas.sentinel.data.Verdict

/** Status colours that carry meaning (verdicts, layer outcomes), separate from the brand accent. */
@Immutable
data class SignalColors(
    val danger: Color,
    val warning: Color,
    val success: Color,
    val neutral: Color,
    val dangerContainer: Color,
    val warningContainer: Color,
    val successContainer: Color,
    val neutralContainer: Color,
) {
    fun of(verdict: Verdict) = when (verdict) {
        Verdict.BLOCK -> danger
        Verdict.FLAG -> warning
        Verdict.CLEAR -> success
        Verdict.UNKNOWN -> neutral
    }

    fun containerOf(verdict: Verdict) = when (verdict) {
        Verdict.BLOCK -> dangerContainer
        Verdict.FLAG -> warningContainer
        Verdict.CLEAR -> successContainer
        Verdict.UNKNOWN -> neutralContainer
    }
}

private val DarkSignals = SignalColors(
    danger = Color(0xFFF87171), warning = Color(0xFFFBBF24), success = Color(0xFF34D399), neutral = Color(0xFF8B98A9),
    dangerContainer = Color(0xFF3A1A1D), warningContainer = Color(0xFF3A2E12),
    successContainer = Color(0xFF0F3027), neutralContainer = Color(0xFF1E2631),
)

private val LightSignals = SignalColors(
    danger = Color(0xFFC62828), warning = Color(0xFFB26A00), success = Color(0xFF1B7F5A), neutral = Color(0xFF5B6675),
    dangerContainer = Color(0xFFFDE8E8), warningContainer = Color(0xFFFFF3D6),
    successContainer = Color(0xFFE1F5EC), neutralContainer = Color(0xFFEEF1F5),
)

val LocalSignals = staticCompositionLocalOf { DarkSignals }

private val DarkScheme = darkColorScheme(
    primary = Color(0xFF5EEAD4),
    onPrimary = Color(0xFF00201B),
    primaryContainer = Color(0xFF123A35),
    onPrimaryContainer = Color(0xFFB4F5EA),
    secondary = Color(0xFF93A4BA),
    onSecondary = Color(0xFF0B0F14),
    background = Color(0xFF0B0F14),
    onBackground = Color(0xFFE6EDF3),
    surface = Color(0xFF0B0F14),
    onSurface = Color(0xFFE6EDF3),
    surfaceVariant = Color(0xFF1A222D),
    onSurfaceVariant = Color(0xFF8B98A9),
    surfaceContainerLowest = Color(0xFF080B0F),
    surfaceContainerLow = Color(0xFF10161E),
    surfaceContainer = Color(0xFF131A23),
    surfaceContainerHigh = Color(0xFF19212B),
    surfaceContainerHighest = Color(0xFF1F2833),
    outline = Color(0xFF2A3544),
    outlineVariant = Color(0xFF1F2833),
    error = Color(0xFFF87171),
    onError = Color(0xFF2B0A0A),
)

private val LightScheme = lightColorScheme(
    primary = Color(0xFF0E7C6F),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFCFF5EE),
    onPrimaryContainer = Color(0xFF00382F),
    secondary = Color(0xFF4F5D70),
    background = Color(0xFFF6F8FA),
    onBackground = Color(0xFF0F1720),
    surface = Color(0xFFF6F8FA),
    onSurface = Color(0xFF0F1720),
    surfaceVariant = Color(0xFFE8ECF1),
    onSurfaceVariant = Color(0xFF5B6675),
    surfaceContainerLowest = Color.White,
    surfaceContainerLow = Color(0xFFFFFFFF),
    surfaceContainer = Color(0xFFFFFFFF),
    surfaceContainerHigh = Color(0xFFF0F3F6),
    surfaceContainerHighest = Color(0xFFE8ECF1),
    outline = Color(0xFFD3DAE2),
    outlineVariant = Color(0xFFE3E8EE),
)

private val AppTypography = Typography().run {
    copy(
        displaySmall = displaySmall.copy(fontWeight = FontWeight.SemiBold, letterSpacing = (-0.5).sp),
        headlineMedium = headlineMedium.copy(fontWeight = FontWeight.SemiBold, letterSpacing = (-0.4).sp),
        headlineSmall = headlineSmall.copy(fontWeight = FontWeight.SemiBold, letterSpacing = (-0.2).sp),
        titleLarge = titleLarge.copy(fontWeight = FontWeight.SemiBold),
        titleMedium = titleMedium.copy(fontWeight = FontWeight.SemiBold),
        labelLarge = labelLarge.copy(fontWeight = FontWeight.SemiBold),
        labelSmall = labelSmall.copy(fontWeight = FontWeight.Medium, letterSpacing = 0.6.sp),
    )
}

/** Hostnames, flow ids and payloads. */
val Mono = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 13.sp, lineHeight = 18.sp)

private val AppShapes = Shapes(
    small = RoundedCornerShape(10.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(22.dp),
)

@Composable
fun VeritasTheme(dark: Boolean = isSystemInDarkTheme(), content: @Composable () -> Unit) {
    androidx.compose.runtime.CompositionLocalProvider(LocalSignals provides if (dark) DarkSignals else LightSignals) {
        MaterialTheme(
            colorScheme = if (dark) DarkScheme else LightScheme,
            typography = AppTypography,
            shapes = AppShapes,
            content = content,
        )
    }
}

object Signals {
    val current: SignalColors
        @Composable get() = LocalSignals.current
}
