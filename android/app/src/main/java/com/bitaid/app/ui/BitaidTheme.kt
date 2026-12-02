package com.bitaid.app.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.size
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

val BitaidOrange = Color(0xFFF7931A)
val BitaidAlwaysDark = Color(0xFF19191C)
val BitaidAlwaysLight = Color(0xFFF5F4F1)
val BitaidRed = Color(0xFFC62828)
val BitaidGreen = Color(0xFF2E7D32)
val BitaidStatusGreen = Color(0xFF18D65A)

data class BitaidPalette(
    val isDark: Boolean,
    val bg: Color,
    val card: Color,
    val border: Color,
    val subtle: Color,
    val text: Color,
    val muted: Color,
    val hexOuterFill: Color,
    val hexOuterStroke: Color,
    val hexRingFill: Color,
    val hexRingStroke: Color,
    val hexCenterFill: Color,
)

val LightBitaidPalette = BitaidPalette(
    isDark = false,
    bg = Color(0xFFF5F4F1),
    card = Color(0xFFFFFFFF),
    border = Color(0xFFE2DFD8),
    subtle = Color(0xFFF0EFEA),
    text = Color(0xFF19191C),
    muted = Color(0xFF5C5A55),
    hexOuterFill = Color(0xFFEFECE6),
    hexOuterStroke = Color(0xFFE2DFD8),
    hexRingFill = Color(0xFFFFFFFF),
    hexRingStroke = Color(0xFFD8D5CD),
    hexCenterFill = Color(0xFFFCE3C2),
)

val DarkBitaidPalette = BitaidPalette(
    isDark = true,
    bg = Color(0xFF19191C),
    card = Color(0xFF232327),
    border = Color(0xFF34343A),
    subtle = Color(0xFF2C2C32),
    text = Color(0xFFF5F4F1),
    muted = Color(0xFFB4B1A9),
    hexOuterFill = Color(0xFF1F1F23),
    hexOuterStroke = Color(0xFF2E2E34),
    hexRingFill = Color(0xFF29292F),
    hexRingStroke = Color(0xFF3C3C44),
    hexCenterFill = Color(0xFF3D2A14),
)

val LocalBitaidPalette = staticCompositionLocalOf { LightBitaidPalette }

val BitaidBg: Color
    @Composable get() = LocalBitaidPalette.current.bg
val BitaidCard: Color
    @Composable get() = LocalBitaidPalette.current.card
val BitaidBorder: Color
    @Composable get() = LocalBitaidPalette.current.border
val BitaidSubtleFill: Color
    @Composable get() = LocalBitaidPalette.current.subtle
val BitaidDark: Color
    @Composable get() = LocalBitaidPalette.current.text
val BitaidMuted: Color
    @Composable get() = LocalBitaidPalette.current.muted

private val BitaidLightColors = lightColorScheme(
    primary = BitaidOrange,
    onPrimary = Color.White,
    secondary = Color(0xFF19191C),
    onSecondary = Color(0xFFF5F4F1),
    background = Color(0xFFF5F4F1),
    onBackground = Color(0xFF19191C),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF19191C),
    surfaceVariant = Color(0xFFF0EFEA),
    onSurfaceVariant = Color(0xFF5C5A55),
    outline = Color(0xFFE2DFD8),
    error = BitaidRed,
    onError = Color.White,
)

private val BitaidDarkColors = darkColorScheme(
    primary = BitaidOrange,
    onPrimary = Color.White,
    secondary = Color(0xFFF5F4F1),
    onSecondary = Color(0xFF19191C),
    background = Color(0xFF19191C),
    onBackground = Color(0xFFF5F4F1),
    surface = Color(0xFF232327),
    onSurface = Color(0xFFF5F4F1),
    surfaceVariant = Color(0xFF2C2C32),
    onSurfaceVariant = Color(0xFFB4B1A9),
    outline = Color(0xFF34343A),
    error = BitaidRed,
    onError = Color.White,
)

@Composable
fun BitaidTheme(
    darkTheme: Boolean = false,
    content: @Composable () -> Unit,
) {
    val palette = if (darkTheme) DarkBitaidPalette else LightBitaidPalette
    val scheme = if (darkTheme) BitaidDarkColors else BitaidLightColors
    MaterialTheme(
        colorScheme = scheme,
    ) {
        CompositionLocalProvider(
            LocalBitaidPalette provides palette,
            LocalContentColor provides palette.text,
        ) {
            content()
        }
    }
}

/**
 * The +Bitaid lockup from `design/Main.dc.html`:
 * four-quadrant geometric cross mark in Bitcoin orange + "Bit" (theme ink) "aid" (orange).
 */
@Composable
fun BitaidLogoLockup(
    modifier: Modifier = Modifier,
    markSize: Dp = 32.dp,
    fontSizeSp: Float = 28f,
) {
    val ink = BitaidDark
    Row(
        modifier = modifier,
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(9.dp),
    ) {
        BitaidCrossMark(color = BitaidOrange, size = markSize)
        Text(
            text = buildAnnotatedString {
                withStyle(SpanStyle(color = ink, fontWeight = FontWeight.Bold)) {
                    append("Bit")
                }
                withStyle(SpanStyle(color = BitaidOrange, fontWeight = FontWeight.Bold)) {
                    append("aid")
                }
            },
            fontSize = fontSizeSp.sp,
            color = ink,
            letterSpacing = (-0.8).sp,
        )
    }
}

@Composable
fun BitaidCrossMark(color: Color, size: Dp, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.size(size)) {
        val sx = this.size.width / 48f
        val sy = this.size.height / 48f
        fun quad(mx: Float, tx: Float, my: Float, ty: Float) {
            fun px(x: Float) = (mx * x + tx) * sx
            fun py(y: Float) = (my * y + ty) * sy
            val p = Path().apply {
                moveTo(px(13f), py(2f))
                lineTo(px(22f), py(2f))
                lineTo(px(22f), py(17f))
                lineTo(px(17f), py(17f))
                lineTo(px(17f), py(22f))
                lineTo(px(2f), py(22f))
                lineTo(px(2f), py(13f))
                lineTo(px(13f), py(13f))
                close()
            }
            drawPath(p, color = color)
        }
        quad(1f, 0f, 1f, 0f)
        quad(-1f, 48f, 1f, 0f)
        quad(1f, 0f, -1f, 48f)
        quad(-1f, 48f, -1f, 48f)
    }
}

/** Phone handset + three orange exclamation marks (`design/Main.dc.html`). */
@Composable
fun BitaidCallerIcon(
    modifier: Modifier = Modifier,
    size: Dp = 64.dp,
    handsetColor: Color = BitaidDark,
    accentColor: Color = BitaidOrange,
) {
    Canvas(modifier = modifier.size(size)) {
        val s = this.size.minDimension / 68f
        val handset = Path().apply {
            moveTo(10f * s, 20f * s)
            cubicTo(10f * s, 16f * s, 14f * s, 15f * s, 17f * s, 16f * s)
            lineTo(22f * s, 21f * s)
            cubicTo(24f * s, 23f * s, 23f * s, 27f * s, 20f * s, 29f * s)
            cubicTo(22f * s, 35f * s, 28f * s, 41f * s, 34f * s, 43f * s)
            lineTo(37f * s, 40f * s)
            cubicTo(39f * s, 38f * s, 43f * s, 38f * s, 45f * s, 40f * s)
            lineTo(50f * s, 45f * s)
            cubicTo(52f * s, 48f * s, 50f * s, 53f * s, 46f * s, 54f * s)
            cubicTo(33f * s, 56f * s, 12f * s, 36f * s, 10f * s, 20f * s)
            close()
        }
        drawPath(handset, color = handsetColor)
        val stroke = Stroke(width = 4.8f * s, cap = StrokeCap.Round)
        drawLine(accentColor, Offset(42f * s, 8f * s), Offset(42f * s, 19f * s), strokeWidth = stroke.width, cap = StrokeCap.Round)
        drawLine(accentColor, Offset(52f * s, 5f * s), Offset(52f * s, 19f * s), strokeWidth = stroke.width, cap = StrokeCap.Round)
        drawLine(accentColor, Offset(62f * s, 2f * s), Offset(62f * s, 19f * s), strokeWidth = stroke.width, cap = StrokeCap.Round)
        drawCircle(accentColor, radius = 3f * s, center = Offset(42f * s, 27f * s))
        drawCircle(accentColor, radius = 3f * s, center = Offset(52f * s, 27f * s))
        drawCircle(accentColor, radius = 3f * s, center = Offset(62f * s, 27f * s))
    }
}

/** Orange shield containing the white Bitaid cross (`design/Main.dc.html`). */
@Composable
fun BitaidShieldIcon(
    modifier: Modifier = Modifier,
    size: Dp = 64.dp,
    shieldColor: Color = BitaidOrange,
) {
    Canvas(modifier = modifier.size(size)) {
        val sx = this.size.width / 48f
        val sy = this.size.height / 48f
        val shield = Path().apply {
            moveTo(24f * sx, 2f * sy)
            lineTo(42f * sx, 8f * sy)
            lineTo(42f * sx, 22f * sy)
            cubicTo(42f * sx, 34f * sy, 34f * sx, 42f * sy, 24f * sx, 46f * sy)
            cubicTo(14f * sx, 42f * sy, 6f * sx, 34f * sy, 6f * sx, 22f * sy)
            lineTo(6f * sx, 8f * sy)
            close()
        }
        drawPath(shield, color = shieldColor)
        fun quad(mx: Float, tx: Float, my: Float, ty: Float) {
            fun px(x: Float) = (12f + (mx * x + tx) * 0.5f) * sx
            fun py(y: Float) = (11f + (my * y + ty) * 0.5f) * sy
            val p = Path().apply {
                moveTo(px(13f), py(2f))
                lineTo(px(22f), py(2f))
                lineTo(px(22f), py(17f))
                lineTo(px(17f), py(17f))
                lineTo(px(17f), py(22f))
                lineTo(px(2f), py(22f))
                lineTo(px(2f), py(13f))
                lineTo(px(13f), py(13f))
                close()
            }
            drawPath(p, color = Color.White)
        }
        quad(1f, 0f, 1f, 0f)
        quad(-1f, 48f, 1f, 0f)
        quad(1f, 0f, -1f, 48f)
        quad(-1f, 48f, -1f, 48f)
    }
}

/** Clipboard / rules icon for the Protocol bottom tab. */
@Composable
fun ProtocolTabIcon(
    color: Color,
    size: Dp = 24.dp,
    modifier: Modifier = Modifier,
) {
    Canvas(modifier = modifier.size(size)) {
        val s = this.size.minDimension / 24f
        val st = Stroke(width = 1.9f * s, cap = StrokeCap.Round)
        drawRoundRect(
            color = color,
            topLeft = Offset(5f * s, 4f * s),
            size = androidx.compose.ui.geometry.Size(14f * s, 17f * s),
            cornerRadius = androidx.compose.ui.geometry.CornerRadius(2.5f * s, 2.5f * s),
            style = st,
        )
        drawRoundRect(
            color = color,
            topLeft = Offset(9f * s, 2.5f * s),
            size = androidx.compose.ui.geometry.Size(6f * s, 3f * s),
            cornerRadius = androidx.compose.ui.geometry.CornerRadius(1.2f * s, 1.2f * s),
            style = st,
        )
        drawLine(color, Offset(8.5f * s, 10f * s), Offset(15.5f * s, 10f * s), strokeWidth = 1.8f * s, cap = StrokeCap.Round)
        drawLine(color, Offset(8.5f * s, 13.5f * s), Offset(15.5f * s, 13.5f * s), strokeWidth = 1.8f * s, cap = StrokeCap.Round)
        drawLine(color, Offset(8.5f * s, 17f * s), Offset(13f * s, 17f * s), strokeWidth = 1.8f * s, cap = StrokeCap.Round)
    }
}

/** Three connected nodes icon for the Connect (chat rooms) bottom tab. */
@Composable
fun ConnectTabIcon(
    color: Color,
    size: Dp = 24.dp,
    modifier: Modifier = Modifier,
) {
    Canvas(modifier = modifier.size(size)) {
        val s = this.size.minDimension / 24f
        val st = Stroke(width = 1.9f * s, cap = StrokeCap.Round)
        val top = Offset(12f * s, 6f * s)
        val left = Offset(6f * s, 17.5f * s)
        val right = Offset(18f * s, 17.5f * s)
        drawLine(color, top, left, strokeWidth = 1.8f * s, cap = StrokeCap.Round)
        drawLine(color, top, right, strokeWidth = 1.8f * s, cap = StrokeCap.Round)
        drawLine(color, left, right, strokeWidth = 1.8f * s, cap = StrokeCap.Round)
        drawCircle(color, radius = 2.6f * s, center = top, style = st)
        drawCircle(color, radius = 2.6f * s, center = left, style = st)
        drawCircle(color, radius = 2.6f * s, center = right, style = st)
    }
}

/** Beacon / siren icon for the Emergency (active case) bottom tab. */
@Composable
fun EmergencyTabIcon(
    color: Color,
    size: Dp = 24.dp,
    modifier: Modifier = Modifier,
) {
    Canvas(modifier = modifier.size(size)) {
        val s = this.size.minDimension / 24f
        val st = Stroke(width = 1.9f * s, cap = StrokeCap.Round)
        val dome = Path().apply {
            moveTo(6.5f * s, 17.5f * s)
            lineTo(7.5f * s, 11.5f * s)
            cubicTo(8f * s, 8f * s, 16f * s, 8f * s, 16.5f * s, 11.5f * s)
            lineTo(17.5f * s, 17.5f * s)
            close()
        }
        drawPath(dome, color = color, style = st)
        drawLine(color, Offset(4.5f * s, 20.5f * s), Offset(19.5f * s, 20.5f * s), strokeWidth = 2f * s, cap = StrokeCap.Round)
        drawLine(color, Offset(12f * s, 3f * s), Offset(12f * s, 5.5f * s), strokeWidth = 1.8f * s, cap = StrokeCap.Round)
        drawLine(color, Offset(4.5f * s, 6.5f * s), Offset(6.5f * s, 8f * s), strokeWidth = 1.8f * s, cap = StrokeCap.Round)
        drawLine(color, Offset(19.5f * s, 6.5f * s), Offset(17.5f * s, 8f * s), strokeWidth = 1.8f * s, cap = StrokeCap.Round)
    }
}
