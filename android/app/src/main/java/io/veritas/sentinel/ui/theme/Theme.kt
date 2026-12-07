package io.veritas.sentinel.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.ExperimentalTextApi
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontVariation
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.veritas.sentinel.R
import io.veritas.sentinel.data.Verdict

/** Status colours that carry meaning (verdicts, layer outcomes), separate from the brand green. */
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

private val LightSignals = SignalColors(
    danger = Color(0xFFA3352B), warning = Color(0xFF7A6214), success = Color(0xFF1D6B3A), neutral = Color(0xFF6B756C),
    dangerContainer = Color(0xFFF7E3DF), warningContainer = Color(0xFFF3ECCF),
    successContainer = Color(0xFFE0EEE2), neutralContainer = Color(0xFFEFE8DA),
)

private val DarkSignals = SignalColors(
    danger = Color(0xFFF09087), warning = Color(0xFFE0C872), success = Color(0xFF8FD4A6), neutral = Color(0xFFA6B3A8),
    dangerContainer = Color(0xFF3A1E1B), warningContainer = Color(0xFF33301A),
    successContainer = Color(0xFF173325), neutralContainer = Color(0xFF1E2C24),
)

val LocalSignals = staticCompositionLocalOf { LightSignals }

/** Forest green on beige. */
private val LightScheme = lightColorScheme(
    primary = Color(0xFF1F3A2E),
    onPrimary = Color(0xFFFFFCF6),
    primaryContainer = Color(0xFFDCE7DC),
    onPrimaryContainer = Color(0xFF142A20),
    secondary = Color(0xFF4E6B5A),
    onSecondary = Color(0xFFFFFCF6),
    secondaryContainer = Color(0xFFE8E0CF),
    onSecondaryContainer = Color(0xFF1C2B23),
    background = Color(0xFFF4EEE2),
    onBackground = Color(0xFF1C2B23),
    surface = Color(0xFFF4EEE2),
    onSurface = Color(0xFF1C2B23),
    surfaceVariant = Color(0xFFEBE3D3),
    onSurfaceVariant = Color(0xFF5E6B5F),
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFFFFCF6),
    surfaceContainer = Color(0xFFFFFCF6),
    surfaceContainerHigh = Color(0xFFF3ECDD),
    surfaceContainerHighest = Color(0xFFEAE2D1),
    outline = Color(0xFFD6CBB5),
    outlineVariant = Color(0xFFE6DDCB),
    error = Color(0xFFA3352B),
)

/** Deep forest with beige text. */
private val DarkScheme = darkColorScheme(
    primary = Color(0xFFB4D3BD),
    onPrimary = Color(0xFF0E1A14),
    primaryContainer = Color(0xFF2F5A45),
    onPrimaryContainer = Color(0xFFE6F0E6),
    secondary = Color(0xFFC9BFA8),
    onSecondary = Color(0xFF1C2B23),
    secondaryContainer = Color(0xFF2A3A30),
    onSecondaryContainer = Color(0xFFEDE6D6),
    background = Color(0xFF0E1712),
    onBackground = Color(0xFFEDE6D6),
    surface = Color(0xFF0E1712),
    onSurface = Color(0xFFEDE6D6),
    surfaceVariant = Color(0xFF1E2C24),
    onSurfaceVariant = Color(0xFFA6B3A8),
    surfaceContainerLowest = Color(0xFF09110D),
    surfaceContainerLow = Color(0xFF121E17),
    surfaceContainer = Color(0xFF15231B),
    surfaceContainerHigh = Color(0xFF1B2B22),
    surfaceContainerHighest = Color(0xFF223429),
    outline = Color(0xFF34473B),
    outlineVariant = Color(0xFF233329),
    error = Color(0xFFF09087),
)

/** Fraunces (OFL, see THIRD_PARTY_NOTICES.md): the same display face as the website. */
@OptIn(ExperimentalTextApi::class)
private fun fraunces(weight: Int) = Font(
    R.font.fraunces,
    weight = FontWeight(weight),
    variationSettings = FontVariation.Settings(FontVariation.weight(weight), FontVariation.Setting("SOFT", 50f)),
)

val Display = FontFamily(fraunces(500), fraunces(600), fraunces(700))

private val AppTypography = Typography().run {
    copy(
        displayLarge = displayLarge.copy(fontFamily = Display, fontWeight = FontWeight.SemiBold, letterSpacing = (-1).sp),
        displayMedium = displayMedium.copy(fontFamily = Display, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.8).sp),
        displaySmall = displaySmall.copy(fontFamily = Display, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.6).sp),
        headlineLarge = headlineLarge.copy(fontFamily = Display, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.5).sp),
        headlineMedium = headlineMedium.copy(fontFamily = Display, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.4).sp),
        headlineSmall = headlineSmall.copy(fontFamily = Display, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.2).sp),
        titleLarge = titleLarge.copy(fontFamily = Display, fontWeight = FontWeight.SemiBold),
        titleMedium = titleMedium.copy(fontWeight = FontWeight.SemiBold),
        labelLarge = labelLarge.copy(fontWeight = FontWeight.SemiBold),
        labelSmall = labelSmall.copy(fontWeight = FontWeight.Medium, letterSpacing = 0.8.sp),
    )
}

/** Hostnames, flow ids and payloads. */
val Mono = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 13.sp, lineHeight = 18.sp)

private val AppShapes = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(12.dp),
    medium = RoundedCornerShape(18.dp),
    large = RoundedCornerShape(24.dp),
    extraLarge = RoundedCornerShape(32.dp),
)

@Composable
fun VeritasTheme(dark: Boolean = isSystemInDarkTheme(), content: @Composable () -> Unit) {
    CompositionLocalProvider(LocalSignals provides if (dark) DarkSignals else LightSignals) {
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
