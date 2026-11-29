package com.bitaid.app.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.size
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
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
val BitaidDark = Color(0xFF19191C)
val BitaidBg = Color(0xFFF5F4F1)
val BitaidCard = Color(0xFFFFFFFF)
val BitaidMuted = Color(0xFF5C5A55)
val BitaidBorder = Color(0xFFE2DFD8)
val BitaidSubtleFill = Color(0xFFF0EFEA)
val BitaidRed = Color(0xFFC62828)
val BitaidGreen = Color(0xFF2E7D32)

private val BitaidColors = lightColorScheme(
    primary = BitaidOrange,
    onPrimary = Color.White,
    secondary = BitaidDark,
    onSecondary = BitaidBg,
    background = BitaidBg,
    onBackground = BitaidDark,
    surface = BitaidCard,
    onSurface = BitaidDark,
    surfaceVariant = BitaidSubtleFill,
    onSurfaceVariant = BitaidMuted,
    outline = BitaidBorder,
    error = BitaidRed,
    onError = Color.White,
)

@Composable
fun BitaidTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = BitaidColors,
    ) {
        CompositionLocalProvider(LocalContentColor provides BitaidDark) {
            content()
        }
    }
}

/**
 * The +Bitaid lockup from `design/Main.dc.html`:
 * four-quadrant geometric cross mark in Bitcoin orange + "Bit" (dark) "aid" (orange).
 */
@Composable
fun BitaidLogoLockup(
    modifier: Modifier = Modifier,
    markSize: Dp = 32.dp,
    fontSizeSp: Float = 28f,
) {
    Row(
        modifier = modifier,
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(9.dp),
    ) {
        BitaidCrossMark(color = BitaidOrange, size = markSize)
        Text(
            text = buildAnnotatedString {
                withStyle(SpanStyle(color = BitaidDark, fontWeight = FontWeight.Bold)) {
                    append("Bit")
                }
                withStyle(SpanStyle(color = BitaidOrange, fontWeight = FontWeight.Bold)) {
                    append("aid")
                }
            },
            fontSize = fontSizeSp.sp,
            color = BitaidDark,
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

/** Dark phone handset + three orange exclamation marks (`design/Main.dc.html`). */
@Composable
fun BitaidCallerIcon(
    modifier: Modifier = Modifier,
    size: Dp = 64.dp,
    handsetColor: Color = BitaidDark,
    accentColor: Color = BitaidOrange,
) {
    Canvas(modifier = modifier.size(size)) {
        val s = this.size.minDimension / 68f
        // Simplified handset silhouette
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
        // Three "!" bars + dots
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
        // White Bitaid cross centered inside shield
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
