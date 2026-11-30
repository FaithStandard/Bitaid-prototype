package com.bitaid.app.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.bitaid.app.FiatQuote

/**
 * Formats sats compactly (`100k sats`, `1.2M sats`, or exact integer below 10,000).
 */
internal fun formatShortSats(sats: Long): String {
    return when {
        sats >= 1_000_000L -> {
            val m = sats / 1_000_000.0
            if (sats % 1_000_000L == 0L) "${sats / 1_000_000L}M sats"
            else "%.1fM sats".format(m).replace(".0M", "M")
        }
        sats >= 10_000L -> {
            val k = sats / 1_000.0
            if (sats % 1_000L == 0L) "${sats / 1_000L}k sats"
            else "%.1fk sats".format(k).replace(".0k", "k")
        }
        else -> "${formatSats(sats)} sats"
    }
}

/**
 * Splits `bounty` (`pots[2]`) into `(documenterShare, intervenerShare)` conserving exact sats:
 * `documenterShare + intervenerShare == bounty`.
 */
internal fun splitBountyPots(bounty: Long, intervenerPct: Int): Pair<Long, Long> {
    val pct = intervenerPct.coerceIn(0, 100).toLong()
    val intervener = (bounty * pct) / 100L
    val documenter = (bounty - intervener).coerceAtLeast(0L)
    return documenter to intervener
}

/**
 * Paid-amount accent color: crisp emerald green so responder payouts stand out clearly against
 * both the neutral deposit stake and the pulsing orange emergency alarm gradient.
 */
@Composable
internal fun paidAmountColor(): Color {
    return if (LocalBitaidPalette.current.isDark) Color(0xFF56C271) else Color(0xFF1F7A38)
}

/**
 * Shared 4-line payment packet component used in IncomingAlertCard and EnRouteTakeoverScreen,
 * matching the in-depth CallerSetupCard line-for-line in pot order:
 *   1   · Deposit stake (bond) — neutral (caller's stake)
 *   2.A · Documentation        — paid accent (shared among documenters)
 *   2.B · Intervention         — paid accent (shared among interveners)
 *   3   · Success              — paid accent (paid when resolved)
 */
@Composable
internal fun PaymentPacketRows(
    deposit: Long,
    bounty: Long,
    reward: Long,
    intervenerPct: Int,
    fiatQuote: FiatQuote?,
    modifier: Modifier = Modifier,
) {
    val (docSats, intSats) = splitBountyPots(bounty, intervenerPct)
    val paidColor = paidAmountColor()
    val neutralColor = BitaidDark

    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        PaymentPacketLine(
            icon = { BondCardBtcIcon(size = 22.dp, color = BitaidMuted) },
            title = "1 · Deposit stake",
            hint = "Caller's stake · returned on honest use",
            sats = deposit,
            fiatQuote = fiatQuote,
            amountColor = neutralColor,
            isPaid = false,
        )
        HorizontalDivider(color = BitaidBorder.copy(alpha = 0.6f))
        PaymentPacketLine(
            icon = { VideoCameraIcon(size = 22.dp, color = paidColor) },
            title = "2.A · Documentation",
            hint = "Shared among documenters (${100 - intervenerPct.coerceIn(0, 100)}%)",
            sats = docSats,
            fiatQuote = fiatQuote,
            amountColor = paidColor,
            isPaid = true,
        )
        PaymentPacketLine(
            icon = { BitaidShieldIcon(size = 22.dp, shieldColor = paidColor) },
            title = "2.B · Intervention",
            hint = "Shared among interveners (${intervenerPct.coerceIn(0, 100)}%)",
            sats = intSats,
            fiatQuote = fiatQuote,
            amountColor = paidColor,
            isPaid = true,
        )
        HorizontalDivider(color = BitaidBorder.copy(alpha = 0.6f))
        PaymentPacketLine(
            icon = { TrophyIcon(size = 22.dp, color = paidColor) },
            title = "3 · Success",
            hint = "Paid when resolved",
            sats = reward,
            fiatQuote = fiatQuote,
            amountColor = paidColor,
            isPaid = true,
        )
    }
}

@Composable
internal fun PaymentPacketLine(
    icon: @Composable () -> Unit,
    title: String,
    hint: String,
    sats: Long,
    fiatQuote: FiatQuote?,
    amountColor: Color,
    isPaid: Boolean,
) {
    val fiatDisp = fiatQuote?.formatApprox(sats)
    val shortSats = formatShortSats(sats)
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Box(modifier = Modifier.size(26.dp), contentAlignment = Alignment.Center) {
            icon()
        }
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                fontSize = 14.sp,
                fontWeight = if (isPaid) FontWeight.SemiBold else FontWeight.Medium,
                color = BitaidDark,
            )
            Text(
                text = hint,
                fontSize = 11.sp,
                color = BitaidMuted,
            )
        }
        Column(horizontalAlignment = Alignment.End) {
            if (fiatDisp != null && !fiatDisp.stale) {
                Text(
                    text = fiatDisp.text.removePrefix("≈ ").trim(),
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                    color = amountColor,
                    textAlign = TextAlign.End,
                )
                Text(
                    text = shortSats,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = amountColor.copy(alpha = 0.85f),
                    textAlign = TextAlign.End,
                )
            } else {
                Text(
                    text = shortSats,
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                    color = amountColor,
                    textAlign = TextAlign.End,
                )
                if (fiatDisp != null) {
                    Text(
                        text = fiatDisp.text,
                        fontSize = 11.sp,
                        color = BitaidMuted.copy(alpha = 0.7f),
                        textAlign = TextAlign.End,
                    )
                }
            }
        }
    }
}

/** Monochrome bond card icon with a crisp ₿ coin badge (never $). */
@Composable
internal fun BondCardBtcIcon(size: Dp, color: Color) {
    Box(modifier = Modifier.size(size), contentAlignment = Alignment.Center) {
        Canvas(modifier = Modifier.size(size)) {
            val w = this.size.width
            val h = this.size.height
            drawRoundRect(
                color = color,
                topLeft = Offset(w * 0.06f, h * 0.16f),
                size = Size(w * 0.88f, h * 0.68f),
                cornerRadius = CornerRadius(w * 0.14f, w * 0.14f),
                style = Stroke(width = w * 0.09f),
            )
            // Top card stripe
            drawLine(
                color = color,
                start = Offset(w * 0.10f, h * 0.34f),
                end = Offset(w * 0.90f, h * 0.34f),
                strokeWidth = w * 0.08f,
            )
            // Bottom-right coin badge circle
            drawCircle(
                color = color,
                radius = w * 0.23f,
                center = Offset(w * 0.72f, h * 0.68f),
            )
        }
        Text(
            text = "₿",
            fontSize = (size.value * 0.38f).sp,
            fontWeight = FontWeight.ExtraBold,
            color = BitaidCard,
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(end = (size.value * 0.13f).dp, bottom = (size.value * 0.04f).dp),
        )
    }
}

/** Monochrome filled video camera icon for 2.A Documentation. */
@Composable
internal fun VideoCameraIcon(size: Dp, color: Color) {
    Canvas(modifier = Modifier.size(size)) {
        val w = this.size.width
        val h = this.size.height
        drawRoundRect(
            color = color,
            topLeft = Offset(w * 0.06f, h * 0.24f),
            size = Size(w * 0.58f, h * 0.52f),
            cornerRadius = CornerRadius(w * 0.12f, w * 0.12f),
        )
        val lens = Path().apply {
            moveTo(w * 0.66f, h * 0.42f)
            lineTo(w * 0.94f, h * 0.26f)
            lineTo(w * 0.94f, h * 0.74f)
            lineTo(w * 0.66f, h * 0.58f)
            close()
        }
        drawPath(lens, color = color)
    }
}

/** Monochrome filled trophy icon for 3 · Success. */
@Composable
internal fun TrophyIcon(size: Dp, color: Color) {
    Canvas(modifier = Modifier.size(size)) {
        val w = this.size.width
        val h = this.size.height
        // Cup body
        val cup = Path().apply {
            moveTo(w * 0.24f, h * 0.14f)
            lineTo(w * 0.76f, h * 0.14f)
            lineTo(w * 0.68f, h * 0.52f)
            quadraticTo(w * 0.50f, h * 0.66f, w * 0.32f, h * 0.52f)
            close()
        }
        drawPath(cup, color = color)
        // Left & right handles
        drawArc(
            color = color,
            startAngle = 90f,
            sweepAngle = 180f,
            useCenter = false,
            topLeft = Offset(w * 0.10f, h * 0.20f),
            size = Size(w * 0.22f, h * 0.26f),
            style = Stroke(width = w * 0.08f, cap = StrokeCap.Round),
        )
        drawArc(
            color = color,
            startAngle = -90f,
            sweepAngle = 180f,
            useCenter = false,
            topLeft = Offset(w * 0.68f, h * 0.20f),
            size = Size(w * 0.22f, h * 0.26f),
            style = Stroke(width = w * 0.08f, cap = StrokeCap.Round),
        )
        // Stem and base
        drawLine(
            color = color,
            start = Offset(w * 0.50f, h * 0.58f),
            end = Offset(w * 0.50f, h * 0.78f),
            strokeWidth = w * 0.12f,
        )
        drawRoundRect(
            color = color,
            topLeft = Offset(w * 0.28f, h * 0.78f),
            size = Size(w * 0.44f, h * 0.12f),
            cornerRadius = CornerRadius(w * 0.05f, w * 0.05f),
        )
    }
}
