package io.github.scisaga.loom

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.unit.dp

private val LightLoomColors = lightColorScheme(
    primary = Color(0xFF6061B6),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFEBEBF6),
    onPrimaryContainer = Color(0xFF4D4E9B),
    secondary = Color(0xFF4D4E9B),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFEBEBF6),
    onSecondaryContainer = Color(0xFF4D4E9B),
    tertiary = Color(0xFF8B641F),
    tertiaryContainer = Color(0xFFFFF7E8),
    background = Color(0xFFFAF7F3),
    onBackground = Color(0xFF242527),
    surface = Color.White,
    onSurface = Color(0xFF242527),
    onSurfaceVariant = Color(0xFF62646B),
    surfaceVariant = Color(0xFFFCFAF7),
    surfaceTint = Color.Transparent,
    surfaceContainerLow = Color(0xFFFCFAF7),
    surfaceContainer = Color.White,
    surfaceContainerHigh = Color.White,
    surfaceContainerHighest = Color(0xFFF2F2F1),
    outline = Color(0xFF7C7F89),
    outlineVariant = Color(0xFFE3E3E7),
    error = Color(0xFFA13F3D),
    errorContainer = Color(0xFFF8EAE8),
)

private val DarkLoomColors = darkColorScheme(
    primary = Color(0xFFAFB0F0),
    onPrimary = Color(0xFF20213B),
    primaryContainer = Color(0xFF3B3D5C),
    onPrimaryContainer = Color(0xFFD2D3FF),
    secondary = Color(0xFFD2D3FF),
    onSecondary = Color(0xFF20213B),
    secondaryContainer = Color(0xFF3B3D5C),
    onSecondaryContainer = Color(0xFFD2D3FF),
    tertiary = Color(0xFFDABC81),
    tertiaryContainer = Color(0xFF403626),
    background = Color(0xFF20232A),
    onBackground = Color(0xFFF1F2F5),
    surface = Color(0xFF2B2E35),
    onSurface = Color(0xFFF1F2F5),
    onSurfaceVariant = Color(0xFFBDC0C8),
    surfaceVariant = Color(0xFF252930),
    surfaceTint = Color.Transparent,
    surfaceContainerLow = Color(0xFF252930),
    surfaceContainer = Color(0xFF2B2E35),
    surfaceContainerHigh = Color(0xFF2B2E35),
    surfaceContainerHighest = Color(0xFF363941),
    outline = Color(0xFF9396A0),
    outlineVariant = Color(0xFF484B53),
    error = Color(0xFFF2A49D),
    errorContainer = Color(0xFF42302E),
)

@Composable
internal fun LoomTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (isSystemInDarkTheme()) DarkLoomColors else LightLoomColors,
        content = content,
    )
}

@Composable
internal fun LoomCheckMark(color: Color, modifier: Modifier) {
    Canvas(modifier) {
        val start = Offset(size.width * .12f, size.height * .53f)
        val middle = Offset(size.width * .39f, size.height * .77f)
        val end = Offset(size.width * .88f, size.height * .23f)
        drawLine(color, start, middle, 1.8.dp.toPx(), StrokeCap.Round)
        drawLine(color, middle, end, 1.8.dp.toPx(), StrokeCap.Round)
    }
}
