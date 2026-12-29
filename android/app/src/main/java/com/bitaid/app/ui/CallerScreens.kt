package com.bitaid.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.bitaid.app.AppSnapshot
import com.bitaid.app.FiatDisplay
import com.bitaid.app.FiatQuote
import com.bitaid.app.ServiceStatus
import kotlinx.coroutines.delay

/**
 * Caller Step 1 of 4 (`CallerSetup.dc.html` + 4-line Payment Packet redesign):
 * Matches the responder Alert and En-route payment packet line-for-line in pot order:
 *   1   · Deposit stake (bond) — neutral (caller's stake)
 *   2.A · Documentation        — paid accent (shared among documenters)
 *   2.B · Intervention         — paid accent (shared among interveners, live split slider)
 *   3   · Success              — paid accent (paid when resolved)
 */
@Composable
fun CallerSetupCard(
    deposit: Long,
    bounty: Long,
    reward: Long,
    intervenerPct: Int,
    capturePct: Int = 50,
    fiatQuote: FiatQuote?,
    onChangeAmounts: (Long, Long, Long) -> Unit,
    onChangeIntervenerPct: (Int) -> Unit,
    onChangeCapturePct: (Int) -> Unit = {},
    onFundEscrows: () -> Unit,
) {
    var openTier by remember { mutableStateOf<String?>("bounty") }
    var editingTier by remember { mutableStateOf<String?>(null) }
    var editText by remember { mutableStateOf("") }
    var editInFiat by remember { mutableStateOf(false) }

    editingTier?.let { tier ->
        val canUseFiat = fiatQuote != null && fiatQuote.pricePerBtc > 0.0
        val effectiveFiat = editInFiat && canUseFiat
        val previewSats: Long? = if (effectiveFiat && fiatQuote != null) {
            editText.trim().toDoubleOrNull()?.let { fiatQuote.fiatToSats(it) }
        } else {
            editText.trim().toLongOrNull()?.takeIf { it >= 0L }
        }
        AlertDialog(
            onDismissRequest = { editingTier = null },
            containerColor = BitaidCard,
            titleContentColor = BitaidDark,
            textContentColor = BitaidDark,
            title = {
                Text(
                    if (effectiveFiat && fiatQuote != null) "Change $tier (${fiatQuote.currency} → sats)" else "Change $tier (sats)",
                    color = BitaidDark,
                )
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    if (canUseFiat && fiatQuote != null) {
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                            listOf(false to "Sats", true to fiatQuote.currency).forEach { (isFiat, label) ->
                                val sel = effectiveFiat == isFiat
                                OutlinedButton(
                                    onClick = {
                                        if (editInFiat != isFiat) {
                                            editInFiat = isFiat
                                            editText = ""
                                        }
                                    },
                                    modifier = Modifier.weight(1f),
                                    shape = RoundedCornerShape(10.dp),
                                    border = BorderStroke(1.5.dp, if (sel) BitaidOrange else BitaidBorder),
                                    colors = ButtonDefaults.outlinedButtonColors(
                                        containerColor = if (sel) BitaidOrange.copy(alpha = 0.14f) else Color.Transparent,
                                    ),
                                ) {
                                    Text(label, fontSize = 13.sp, color = BitaidDark, fontWeight = if (sel) FontWeight.Bold else FontWeight.Normal)
                                }
                            }
                        }
                    }
                    OutlinedTextField(
                        value = editText,
                        onValueChange = { editText = it },
                        singleLine = true,
                        keyboardOptions = KeyboardOptions(
                            keyboardType = if (effectiveFiat) KeyboardType.Decimal else KeyboardType.Number,
                        ),
                        placeholder = {
                            Text(
                                if (effectiveFiat && fiatQuote != null) "Amount in ${fiatQuote.currency}" else "Amount in sats",
                                color = BitaidMuted,
                            )
                        },
                    )
                    if (effectiveFiat && fiatQuote != null && previewSats != null) {
                        val typedFiat = editText.trim().toDoubleOrNull() ?: 0.0
                        Text(
                            text = "${formatSats(previewSats)} sats (≈ ${FiatQuote.formatMoney(typedFiat, fiatQuote.currency)} at ${fiatQuote.timeLabel()})",
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = BitaidDark,
                        )
                        Text(
                            text = "Converted once to sats. The escrow locks sats only.",
                            fontSize = 11.sp,
                            color = BitaidMuted,
                        )
                    } else if (!effectiveFiat && fiatQuote != null && previewSats != null) {
                        fiatQuote.formatApprox(previewSats)?.let { disp ->
                            Text(
                                text = disp.text,
                                fontSize = 12.sp,
                                color = if (disp.stale) BitaidMuted.copy(alpha = 0.65f) else BitaidMuted,
                            )
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = previewSats != null,
                    onClick = {
                        val v = previewSats
                        if (v != null && v >= 0L) {
                            when (tier) {
                                "Deposit" -> onChangeAmounts(v, bounty, reward)
                                "Bounty" -> onChangeAmounts(deposit, v, reward)
                                "Outcome reward" -> onChangeAmounts(deposit, bounty, v)
                            }
                        }
                        editingTier = null
                    },
                ) {
                    Text("Save", color = BitaidOrange, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { editingTier = null }) {
                    Text("Cancel", color = BitaidMuted)
                }
            },
        )
    }

    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Text("Step 1 of 4", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = Color(0xFFA85A00))
        Text("Choose your offer", fontSize = 25.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
        Text(
            "What responders see when you call. It waits in escrows on your node, and nobody can touch it before a case.",
            fontSize = 14.sp,
            color = BitaidMuted,
            lineHeight = 20.sp,
        )

        val paidColor = paidAmountColor()
        val pct = intervenerPct.coerceIn(50, 90)
        val (docSats, intSats) = splitBountyPots(bounty, pct)

        // 1 · Deposit stake (bond) — neutral color (caller's stake, not a responder payout)
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(18.dp))
                .clickable { openTier = if (openTier == "deposit") null else "deposit" },
            shape = RoundedCornerShape(18.dp),
            color = BitaidCard,
            border = BorderStroke(1.dp, if (openTier == "deposit") BitaidDark else BitaidBorder),
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                PaymentPacketLine(
                    icon = { BondCardBtcIcon(size = 24.dp, color = BitaidMuted) },
                    title = "1 · Deposit stake",
                    hint = "Caller's stake · returned on honest use",
                    sats = deposit,
                    fiatQuote = fiatQuote,
                    amountColor = BitaidDark,
                    isPaid = false,
                )
                if (openTier == "deposit") {
                    Text(
                        text = "Returned when the case closes honestly. Forfeited only if arbitrators find misuse (a false alert, staged incident, or a fight you started). Not a payment to responders.",
                        fontSize = 13.sp,
                        lineHeight = 19.sp,
                        color = BitaidMuted,
                    )
                    OutlinedButton(
                        onClick = {
                            editInFiat = false
                            editText = deposit.toString()
                            editingTier = "Deposit"
                        },
                        shape = RoundedCornerShape(10.dp),
                    ) {
                        Text("Edit deposit stake", color = BitaidDark, fontSize = 13.sp)
                    }
                }
            }
        }

        // 2.A · Documentation + 2.B · Intervention (grouped Arrival Bounty pot with split slider)
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(18.dp))
                .clickable { openTier = if (openTier == "bounty") null else "bounty" },
            shape = RoundedCornerShape(18.dp),
            color = BitaidCard,
            border = BorderStroke(1.dp, if (openTier == "bounty") BitaidOrange else BitaidBorder),
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                PaymentPacketLine(
                    icon = { VideoCameraIcon(size = 24.dp, color = paidColor) },
                    title = "2.A · Documentation",
                    hint = "Shared among documenters (${100 - pct}%)",
                    sats = docSats,
                    fiatQuote = fiatQuote,
                    amountColor = paidColor,
                    isPaid = true,
                )
                HorizontalDivider(color = BitaidBorder.copy(alpha = 0.5f))
                PaymentPacketLine(
                    icon = { BitaidShieldIcon(size = 24.dp, shieldColor = paidColor) },
                    title = "2.B · Intervention",
                    hint = "Shared among interveners ($pct%)",
                    sats = intSats,
                    fiatQuote = fiatQuote,
                    amountColor = paidColor,
                    isPaid = true,
                )
                if (openTier == "bounty") {
                    Text(
                        text = "Both lines come from one arrival bounty pot (${formatShortSats(bounty)}), split by the template's ratio. Documenters record evidence; interveners act to protect. Anyone who accepts and never arrives gets nothing.",
                        fontSize = 13.sp,
                        lineHeight = 19.sp,
                        color = BitaidMuted,
                    )
                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text("Documentation ${100 - pct}%", fontSize = 12.sp, color = BitaidMuted)
                            Text("Intervention $pct%", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = paidColor)
                        }
                        Slider(
                            value = pct.toFloat(),
                            onValueChange = { v -> onChangeIntervenerPct((v / 5f).toInt() * 5) },
                            valueRange = 50f..90f,
                            steps = 7,
                            colors = SliderDefaults.colors(
                                thumbColor = BitaidOrange,
                                activeTrackColor = BitaidOrange,
                                inactiveTrackColor = BitaidBorder,
                            ),
                        )
                    }
                    OutlinedButton(
                        onClick = {
                            editInFiat = false
                            editText = bounty.toString()
                            editingTier = "Bounty"
                        },
                        shape = RoundedCornerShape(10.dp),
                    ) {
                        Text("Edit arrival bounty (${formatShortSats(bounty)})", color = BitaidDark, fontSize = 13.sp)
                    }
                }
            }
        }

        // 3 · Success (Outcome reward pot)
        val capPct = capturePct.coerceIn(0, 50)
        val capSats = (reward * capPct.toLong()) / 100L
        val protSats = (reward - capSats).coerceAtLeast(0L)
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(18.dp))
                .clickable { openTier = if (openTier == "reward") null else "reward" },
            shape = RoundedCornerShape(18.dp),
            color = BitaidCard,
            border = BorderStroke(1.dp, if (openTier == "reward") BitaidOrange else BitaidBorder),
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                PaymentPacketLine(
                    icon = { TrophyIcon(size = 24.dp, color = paidColor) },
                    title = "3 · Success",
                    hint = if (capPct > 0) {
                        "Protection ${100 - capPct}% (${formatShortSats(protSats)}) · Capture $capPct% (${formatShortSats(capSats)})"
                    } else {
                        "Protection 100% · Capture 0% (off)"
                    },
                    sats = reward,
                    fiatQuote = fiatQuote,
                    amountColor = paidColor,
                    isPaid = true,
                )
                if (openTier == "reward") {
                    Text(
                        text = "Paid when the emergency is resolved, or at a good-faith share if responders tried but could not resolve it through no fault of their own. Capture share is reserved from this pot (0–50%; default 50% for security alerts).",
                        fontSize = 13.sp,
                        lineHeight = 19.sp,
                        color = BitaidMuted,
                    )
                    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text("Protection ${100 - capPct}%", fontSize = 12.sp, color = BitaidMuted)
                            Text("Capture $capPct%", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = paidColor)
                        }
                        Slider(
                            value = capPct.toFloat(),
                            onValueChange = { v ->
                                onChangeCapturePct((((v / 5f) + 0.5f).toInt() * 5).coerceIn(0, 50))
                            },
                            valueRange = 0f..50f,
                            steps = 9,
                            colors = SliderDefaults.colors(
                                thumbColor = BitaidOrange,
                                activeTrackColor = BitaidOrange,
                                inactiveTrackColor = BitaidBorder,
                            ),
                        )
                    }
                    OutlinedButton(
                        onClick = {
                            editInFiat = false
                            editText = reward.toString()
                            editingTier = "Outcome reward"
                        },
                        shape = RoundedCornerShape(10.dp),
                    ) {
                        Text("Edit success reward", color = BitaidDark, fontSize = 13.sp)
                    }
                }
            }
        }

        val maxPaidSats = bounty + reward
        val maxPaidFiat = fiatQuote?.formatApprox(maxPaidSats)
        val totalSats = deposit + bounty + reward
        val totalFiat = fiatQuote?.formatApprox(totalSats)
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 4.dp, vertical = 4.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("Paid to responders (up to)", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                Column(horizontalAlignment = Alignment.End) {
                    Text(
                        text = if (maxPaidFiat != null && !maxPaidFiat.stale) {
                            "${maxPaidFiat.text.removePrefix("≈ ").trim()} · ${formatShortSats(maxPaidSats)}"
                        } else {
                            formatShortSats(maxPaidSats)
                        },
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Bold,
                        color = paidColor,
                    )
                }
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text("Locked in escrow (incl. deposit)", fontSize = 13.sp, color = BitaidMuted)
                Text(
                    text = if (totalFiat != null && !totalFiat.stale) {
                        "${totalFiat.text.removePrefix("≈ ").trim()} · ${formatShortSats(totalSats)}"
                    } else {
                        formatShortSats(totalSats)
                    },
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Medium,
                    color = BitaidDark,
                )
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            StepBarItem("2. Fund the escrows", Modifier.weight(1f))
            StepBarItem("3. Network confirms", Modifier.weight(1f))
            StepBarItem("4. Ready", Modifier.weight(1f))
        }

        Button(
            onClick = onFundEscrows,
            modifier = Modifier
                .fillMaxWidth()
                .height(54.dp),
            shape = RoundedCornerShape(16.dp),
            colors = ButtonDefaults.buttonColors(containerColor = BitaidDark, contentColor = BitaidBg),
        ) {
            Text("Fund the escrows", fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
        }
    }
}

@Composable
private fun OfferTierCard(
    name: String,
    short: String,
    amount: String,
    fiat: FiatDisplay?,
    detail: String,
    typical: String,
    tint: Color,
    glyph: String,
    expanded: Boolean,
    onToggle: () -> Unit,
    onChangeAmount: () -> Unit,
) {
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(16.dp))
            .clickable(onClick = onToggle),
        shape = RoundedCornerShape(16.dp),
        color = BitaidCard,
        border = BorderStroke(2.dp, if (expanded) BitaidOrange else BitaidCard),
    ) {
        Column {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(14.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(48.dp)
                        .clip(RoundedCornerShape(14.dp))
                        .background(tint),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(glyph, fontSize = 20.sp)
                }
                Column(modifier = Modifier.weight(1f)) {
                    Text(name, fontSize = 16.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                    Text(short, fontSize = 13.sp, color = BitaidMuted)
                }
                Column(horizontalAlignment = Alignment.End) {
                    Text(amount, fontSize = 16.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                    Text("sats", fontSize = 12.sp, color = BitaidMuted)
                    if (fiat != null) {
                        Text(
                            text = fiat.text,
                            fontSize = 11.sp,
                            color = if (fiat.stale) BitaidMuted.copy(alpha = 0.65f) else BitaidMuted,
                        )
                    }
                }
            }
            if (expanded) {
                Column(modifier = Modifier.padding(start = 74.dp, end = 16.dp, bottom = 14.dp)) {
                    Text(detail, fontSize = 13.sp, color = BitaidDark, lineHeight = 19.sp)
                    Spacer(Modifier.height(10.dp))
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Surface(
                            modifier = Modifier
                                .clip(RoundedCornerShape(10.dp))
                                .clickable(onClick = onChangeAmount),
                            shape = RoundedCornerShape(10.dp),
                            color = BitaidBg,
                        ) {
                            Text(
                                "Change amount",
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = BitaidDark,
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                            )
                        }
                        Text(typical, fontSize = 12.sp, color = BitaidMuted)
                    }
                }
            }
        }
    }
}

@Composable
private fun StepBarItem(label: String, modifier: Modifier = Modifier) {
    Column(modifier = modifier, verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(4.dp)
                .clip(RoundedCornerShape(2.dp))
                .background(Color(0xFFD8D5CD)),
        )
        Text(label, fontSize = 11.sp, color = BitaidMuted)
    }
}

/**
 * Caller Home (CallerHome.dc.html):
 * - Primary trigger: Fingerprint sensor (BiometricPrompt).
 * - Fallback trigger (selectable in Settings so both can be tested):
 *   "pattern" -> swipe 1-2-3 in center column then tap 4 with osu!-style approach ring;
 *   "hold"    -> single-motion 1.5 s press-and-hold with radial fill.
 * - Logs trigger kind + touch-to-fire ms + abandoned attempts.
 * - Historical-only stats (no live responder count).
 */
@Composable
fun CallerHomeReadyBody(
    totalOfferSats: Long,
    fiatQuote: FiatQuote?,
    fallbackMode: String,
    onFingerprintSos: () -> Unit,
    onGestureTriggered: (triggerKind: String, touchToFireMs: Long) -> Unit,
    onGestureAbandoned: (triggerKind: String) -> Unit,
    onCancelSession: () -> Unit,
) {
    Column(
        modifier = Modifier.fillMaxWidth(),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Spacer(Modifier.height(8.dp))

        if (fallbackMode == "pattern") {
            ExclamationPatternTrigger(
                onTriggered = { ms -> onGestureTriggered("pattern", ms) },
                onAbandoned = { onGestureAbandoned("pattern") },
            )
            Text(
                "Draw ! to call for help",
                fontSize = 22.sp,
                fontWeight = FontWeight.SemiBold,
                color = BitaidDark,
                textAlign = TextAlign.Center,
            )
            Text(
                "Swipe down through 1, 2, 3, then tap 4. Or use your fingerprint sensor below. You get 3 seconds to cancel.",
                fontSize = 14.sp,
                color = BitaidMuted,
                textAlign = TextAlign.Center,
                modifier = Modifier.padding(horizontal = 12.dp),
            )
        } else {
            PressAndHoldTrigger(
                onTriggered = { ms -> onGestureTriggered("hold", ms) },
                onAbandoned = { onGestureAbandoned("hold") },
            )
            Text(
                "Hold to call for help",
                fontSize = 22.sp,
                fontWeight = FontWeight.SemiBold,
                color = BitaidDark,
                textAlign = TextAlign.Center,
            )
            Text(
                "Press and hold the orange circle for 1.5 seconds, or use your fingerprint sensor below. You get 3 seconds to cancel.",
                fontSize = 14.sp,
                color = BitaidMuted,
                textAlign = TextAlign.Center,
                modifier = Modifier.padding(horizontal = 12.dp),
            )
        }

        Button(
            onClick = onFingerprintSos,
            modifier = Modifier
                .fillMaxWidth()
                .height(54.dp),
            shape = RoundedCornerShape(16.dp),
            colors = ButtonDefaults.buttonColors(containerColor = BitaidDark, contentColor = BitaidBg),
        ) {
            Text("Arm fingerprint sensor", fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
        }
        Text(
            "Android shows its system fingerprint sheet when ready — touch the sensor for a 3-second countdown, or dismiss the sheet to use the gesture above.",
            fontSize = 12.sp,
            color = BitaidMuted,
            textAlign = TextAlign.Center,
            modifier = Modifier.padding(horizontal = 8.dp),
        )

        // Historical-only stats (zero live responder counts)
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            color = BitaidCard,
            border = BorderStroke(1.dp, BitaidBorder),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 14.dp, horizontal = 12.dp),
                horizontalArrangement = Arrangement.SpaceEvenly,
            ) {
                StatCell("–", "alerts this week")
                StatCell("–", "typical arrival")
                val offerFiat = fiatQuote?.formatApprox(totalOfferSats)
                StatCell(
                    value = formatCompactSats(totalOfferSats),
                    label = if (offerFiat != null) "sats (${offerFiat.text})" else "sats on offer",
                )
            }
        }

        TextButton(onClick = onCancelSession) {
            Text("Disconnect caller", color = BitaidMuted, fontSize = 13.sp)
        }
    }
}

@Composable
private fun StatCell(value: String, label: String) {
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
        Text(value, fontSize = 18.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
        Text(label, fontSize = 12.sp, color = BitaidMuted)
    }
}

@Composable
private fun PressAndHoldTrigger(
    onTriggered: (Long) -> Unit,
    onAbandoned: () -> Unit,
) {
    var holding by remember { mutableStateOf(false) }
    var progress by remember { mutableFloatStateOf(0f) }
    var startMs by remember { mutableLongStateOf(0L) }

    LaunchedEffect(holding) {
        if (holding) {
            startMs = System.currentTimeMillis()
            val durationMs = 1500L
            while (holding) {
                val elapsed = System.currentTimeMillis() - startMs
                progress = (elapsed.toFloat() / durationMs).coerceIn(0f, 1f)
                if (elapsed >= durationMs) {
                    holding = false
                    progress = 0f
                    onTriggered(elapsed)
                    break
                }
                delay(25L)
            }
        } else {
            progress = 0f
        }
    }

    Box(
        modifier = Modifier
            .size(240.dp)
            .clip(CircleShape)
            .background(BitaidOrange.copy(alpha = 0.14f))
            .pointerInput(Unit) {
                detectTapGestures(
                    onPress = {
                        holding = true
                        val released = tryAwaitRelease()
                        if (holding) {
                            holding = false
                            if (released) onAbandoned()
                        }
                    },
                )
            },
        contentAlignment = Alignment.Center,
    ) {
        Canvas(modifier = Modifier.size(216.dp)) {
            drawCircle(color = BitaidOrange, radius = size.minDimension * 0.44f)
            if (progress > 0f) {
                drawArc(
                    color = BitaidAlwaysDark,
                    startAngle = -90f,
                    sweepAngle = 360f * progress,
                    useCenter = false,
                    style = Stroke(width = 10.dp.toPx(), cap = StrokeCap.Round),
                )
            }
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text("SOS", color = BitaidAlwaysDark, fontSize = 42.sp, fontWeight = FontWeight.Bold)
            Text(
                if (holding) "Keep holding..." else "Hold 1.5 s",
                color = BitaidAlwaysDark.copy(alpha = 0.85f),
                fontSize = 14.sp,
                fontWeight = FontWeight.Medium,
            )
        }
    }
}

@Composable
private fun ExclamationPatternTrigger(
    onTriggered: (Long) -> Unit,
    onAbandoned: () -> Unit,
) {
    // Stage 0: waiting for swipe 1 -> 2 -> 3; Stage 1: waiting for tap on dot 4 (with approach ring)
    var stage by remember { mutableIntStateOf(0) }
    var hit1 by remember { mutableStateOf(false) }
    var hit2 by remember { mutableStateOf(false) }
    var hit3 by remember { mutableStateOf(false) }
    var firstTouchMs by remember { mutableLongStateOf(0L) }
    var ringFrac by remember { mutableFloatStateOf(1f) }

    LaunchedEffect(stage) {
        if (stage == 1) {
            val windowMs = 2500L
            val t0 = System.currentTimeMillis()
            while (stage == 1) {
                val e = System.currentTimeMillis() - t0
                ringFrac = (1f - e.toFloat() / windowMs).coerceIn(0f, 1f)
                if (e >= windowMs) {
                    stage = 0
                    hit1 = false; hit2 = false; hit3 = false
                    onAbandoned()
                    break
                }
                delay(25L)
            }
        } else {
            ringFrac = 1f
        }
    }

    Box(
        modifier = Modifier
            .size(248.dp)
            .clip(CircleShape)
            .background(BitaidOrange.copy(alpha = 0.14f))
            .pointerInput(stage) {
                if (stage == 0) {
                    detectDragGestures(
                        onDragStart = { offset ->
                            firstTouchMs = System.currentTimeMillis()
                            hit1 = false; hit2 = false; hit3 = false
                            val cx = size.width * 0.5f
                            val d1 = Offset(cx, size.height * 0.23f)
                            if ((offset - d1).getDistance() < size.width * 0.18f) hit1 = true
                        },
                        onDrag = { change, _ ->
                            val pos = change.position
                            val cx = size.width * 0.5f
                            val r = size.width * 0.16f
                            if (!hit1 && (pos - Offset(cx, size.height * 0.23f)).getDistance() < r) hit1 = true
                            if (hit1 && !hit2 && (pos - Offset(cx, size.height * 0.42f)).getDistance() < r) hit2 = true
                            if (hit2 && !hit3 && (pos - Offset(cx, size.height * 0.61f)).getDistance() < r) hit3 = true
                        },
                        onDragEnd = {
                            if (hit1 && hit2 && hit3) {
                                stage = 1
                            } else {
                                hit1 = false; hit2 = false; hit3 = false
                                onAbandoned()
                            }
                        },
                        onDragCancel = {
                            hit1 = false; hit2 = false; hit3 = false
                            onAbandoned()
                        },
                    )
                } else {
                    detectTapGestures { offset ->
                        val cx = size.width * 0.5f
                        val d4 = Offset(cx, size.height * 0.80f)
                        if ((offset - d4).getDistance() < size.width * 0.22f) {
                            val ms = (System.currentTimeMillis() - firstTouchMs).coerceAtLeast(0L)
                            stage = 0
                            hit1 = false; hit2 = false; hit3 = false
                            onTriggered(ms)
                        } else {
                            stage = 0
                            hit1 = false; hit2 = false; hit3 = false
                            onAbandoned()
                        }
                    }
                }
            },
        contentAlignment = Alignment.Center,
    ) {
        Canvas(modifier = Modifier.size(226.dp)) {
            val w = size.width
            val h = size.height
            drawCircle(color = BitaidOrange, radius = size.minDimension * 0.48f)
            val cx = w * 0.5f
            val lx = w * 0.29f
            val rx = w * 0.71f
            val ys = listOf(h * 0.23f, h * 0.42f, h * 0.61f)
            // Side grid dots
            for (y in ys) {
                drawCircle(BitaidAlwaysDark.copy(alpha = 0.22f), radius = 5.dp.toPx(), center = Offset(lx, y))
                drawCircle(BitaidAlwaysDark.copy(alpha = 0.22f), radius = 5.dp.toPx(), center = Offset(rx, y))
            }
            // Center vertical bar
            drawLine(
                color = if (hit3 || stage == 1) Color.White else BitaidAlwaysDark,
                start = Offset(cx, ys[0]),
                end = Offset(cx, ys[2]),
                strokeWidth = 16.dp.toPx(),
                cap = StrokeCap.Round,
            )
            // Dots 1, 2, 3
            val hits = listOf(hit1 || stage == 1, hit2 || stage == 1, hit3 || stage == 1)
            for (i in 0..2) {
                drawCircle(
                    color = if (hits[i]) BitaidGreen else BitaidAlwaysDark,
                    radius = 13.dp.toPx(),
                    center = Offset(cx, ys[i]),
                )
            }
            // Dot 4 + osu!-style approach ring
            val d4 = Offset(cx, h * 0.80f)
            val approachR = (15.dp.toPx() + 18.dp.toPx() * ringFrac)
            drawCircle(
                color = if (stage == 1) Color.White else BitaidAlwaysDark.copy(alpha = 0.45f),
                radius = approachR,
                center = d4,
                style = Stroke(width = 3.dp.toPx()),
            )
            drawCircle(
                color = if (stage == 1) Color.White else BitaidAlwaysDark,
                radius = 15.dp.toPx(),
                center = d4,
            )
        }
    }
}

/**
 * 3-second dark cancel countdown (CallerSending.dc.html).
 */
@Composable
fun CallerSendingOverlay(
    onSendNow: () -> Unit,
    onCancel: () -> Unit,
) {
    var secsLeft by remember { mutableIntStateOf(3) }
    var frac by remember { mutableFloatStateOf(1f) }

    LaunchedEffect(Unit) {
        val totalMs = 3000L
        val t0 = System.currentTimeMillis()
        while (true) {
            val e = System.currentTimeMillis() - t0
            frac = (1f - e.toFloat() / totalMs).coerceIn(0f, 1f)
            secsLeft = kotlin.math.ceil((totalMs - e).coerceAtLeast(0L) / 1000.0).toInt().coerceIn(0, 3)
            if (e >= totalMs) {
                onSendNow()
                break
            }
            delay(30L)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(BitaidAlwaysDark)
            .padding(horizontal = 24.dp, vertical = 64.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text("Calling for help in", fontSize = 15.sp, color = Color(0xFFCFCCC4))
        Spacer(Modifier.height(32.dp))
        Box(modifier = Modifier.size(224.dp), contentAlignment = Alignment.Center) {
            Canvas(modifier = Modifier.fillMaxSize()) {
                val sw = 12.dp.toPx()
                drawCircle(color = Color(0xFF2E2E33), style = Stroke(width = sw))
                drawArc(
                    color = BitaidOrange,
                    startAngle = -90f,
                    sweepAngle = 360f * frac,
                    useCenter = false,
                    style = Stroke(width = sw, cap = StrokeCap.Round),
                    size = Size(size.width, size.height),
                )
            }
            Text("$secsLeft", color = BitaidAlwaysLight, fontSize = 96.sp, fontWeight = FontWeight.Bold)
        }
        Spacer(Modifier.height(36.dp))
        Text(
            "Nothing is sent until the count ends. Then responders near you see the alert and your offer.",
            fontSize = 15.sp,
            color = Color(0xFFCFCCC4),
            textAlign = TextAlign.Center,
            lineHeight = 22.sp,
        )
        Spacer(Modifier.weight(1f))
        Button(
            onClick = onCancel,
            modifier = Modifier
                .fillMaxWidth()
                .height(68.dp),
            shape = RoundedCornerShape(20.dp),
            colors = ButtonDefaults.buttonColors(containerColor = BitaidAlwaysLight, contentColor = BitaidAlwaysDark),
        ) {
            Text("Cancel", color = BitaidAlwaysDark, fontSize = 21.sp, fontWeight = FontWeight.SemiBold)
        }
        Spacer(Modifier.height(14.dp))
        TextButton(onClick = onSendNow) {
            Text("Send now", color = BitaidOrange, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
        }
    }
}

private data class TriageTile(
    val id: String,
    val label: String,
    val payload: String,
    val urgent: Boolean,
    val page: Int, // 0 = Situation, 1 = Context
)

private val TRIAGE_TILES = listOf(
    // Page 0: Situation (2x4 grid)
    TriageTile("armed", "Armed threat", "Threat: Armed threat / weapon seen", urgent = true, page = 0),
    TriageTile("here", "Attacker here", "Attacker: Still here", urgent = true, page = 0),
    TriageTile("multiple", "Multiple attackers", "Attackers: Multiple", urgent = true, page = 0),
    TriageTile("medical", "Medical / Injured", "Medical: Someone is injured", urgent = true, page = 0),
    TriageTile("fire", "Fire / Smoke", "Hazard: Fire or smoke", urgent = true, page = 0),
    TriageTile("intruder", "Break-in / Intruder", "Threat: Intruder / break-in", urgent = false, page = 0),
    TriageTile("following", "Following / Suspicious", "Threat: Suspicious person / following", urgent = false, page = 0),
    TriageTile("assist", "Need assistance", "General: Need urgent assistance", urgent = false, page = 0),
    // Page 1: Context (2x3 grid)
    TriageTile("indoors", "Indoors", "Location: Indoors", urgent = false, page = 1),
    TriageTile("outdoors", "Outdoors", "Location: Outdoors", urgent = false, page = 1),
    TriageTile("vehicle", "In a vehicle", "Location: In a vehicle", urgent = false, page = 1),
    TriageTile("moving", "Moving", "Location: Moving", urgent = false, page = 1),
    TriageTile("silent", "Can't speak", "Comms: Caller cannot speak", urgent = true, page = 1),
    TriageTile("left", "Attacker left", "Attacker: Left the scene", urgent = false, page = 1),
)

/**
 * Caller Active screen:
 * - "Alert sent M:SS ago" pill + "I'm safe now" (normal PIN vs. duress PIN).
 * - "Help is coming" + confirmed responder count + Recording indicator + optional state emergency dial button.
 * - 2-page visual icon-tile triage grid with double-tap confirmation (misstap-proof):
 *   tap once to arm ("Tap again to send"), tap again to send immediately to confirmed responders.
 * - "Hold to talk" and "Type" quick-update buttons.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun CallerActiveBody(
    snap: AppSnapshot,
    normalPin: String,
    duressPin: String,
    stateEmergencyNumber: String = "",
    stateEmergencyLabel: String = "",
    callerCallbackNumber: String = "",
    onCallStateEmergency: () -> Unit = {},
    onStopRecording: () -> Unit = {},
    onSendUpdate: (kind: String, body: String) -> Unit,
    onRealCancel: () -> Unit,
) {
    var tick by remember { mutableIntStateOf(0) }
    LaunchedEffect(snap.callerSentAtMs) {
        while (true) {
            delay(1000L)
            tick++
        }
    }
    val elapsed = if (tick >= 0 && snap.callerSentAtMs > 0L) {
        ((System.currentTimeMillis() - snap.callerSentAtMs).coerceAtLeast(0L)) / 1000L
    } else {
        0L
    }
    val clock = "%d:%02d".format(elapsed / 60L, elapsed % 60L)

    var triagePage by remember { mutableIntStateOf(0) }
    var armedTileId by remember { mutableStateOf<String?>(null) }
    var sentTileIds by remember { mutableStateOf(emptySet<String>()) }
    val answered = remember { mutableStateListOf<Pair<String, String>>() }
    var showTypeDialog by remember { mutableStateOf(false) }
    var noteText by remember { mutableStateOf("") }
    var showPinDialog by remember { mutableStateOf(false) }
    var pinDialogMode by remember { mutableStateOf("cancel") } // "cancel" or "stop_rec"
    var pinInput by remember { mutableStateOf("") }
    var duressDecoyActive by remember { mutableStateOf(false) }

    // Auto-disarm an unconfirmed first tap after 4 seconds so stray touches never linger.
    LaunchedEffect(armedTileId) {
        if (armedTileId != null) {
            delay(4000L)
            armedTileId = null
        }
    }

    if (duressDecoyActive) {
        // Duress decoy screen: looks cancelled to an aggressor while alert continues silently.
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(20.dp),
            color = BitaidCard,
            border = BorderStroke(1.dp, BitaidBorder),
        ) {
            Column(
                modifier = Modifier.padding(24.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text("Alert cancelled", fontSize = 20.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                Text("You are back to standby.", fontSize = 14.sp, color = BitaidMuted)
            }
        }
        return
    }

    if (showTypeDialog) {
        AlertDialog(
            onDismissRequest = { showTypeDialog = false },
            containerColor = BitaidCard,
            titleContentColor = BitaidDark,
            textContentColor = BitaidDark,
            title = { Text("Send note to responders", color = BitaidDark) },
            text = {
                OutlinedTextField(
                    value = noteText,
                    onValueChange = { noteText = it },
                    placeholder = { Text("Door code, floor, description...", color = BitaidMuted) },
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    if (noteText.isNotBlank()) {
                        onSendUpdate("text", noteText.trim())
                        answered.add("Note" to noteText.trim())
                        noteText = ""
                    }
                    showTypeDialog = false
                }) {
                    Text("Send", color = BitaidOrange, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showTypeDialog = false }) { Text("Cancel", color = BitaidMuted) }
            },
        )
    }

    if (showPinDialog) {
        AlertDialog(
            onDismissRequest = { showPinDialog = false },
            containerColor = BitaidCard,
            titleContentColor = BitaidDark,
            textContentColor = BitaidDark,
            title = {
                Text(
                    if (pinDialogMode == "stop_rec") "Stop local recording" else "Confirm you are safe",
                    color = BitaidDark,
                )
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        if (pinDialogMode == "stop_rec") {
                            "Enter your normal PIN to stop local recording."
                        } else {
                            "Enter your cancel PIN to stop the alert."
                        },
                        fontSize = 14.sp,
                        color = BitaidMuted,
                    )
                    OutlinedTextField(
                        value = pinInput,
                        onValueChange = { pinInput = it },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                        placeholder = { Text("PIN", color = BitaidMuted) },
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    val entered = pinInput.trim()
                    pinInput = ""
                    showPinDialog = false
                    if (pinDialogMode == "stop_rec") {
                        if (normalPin.isEmpty() || entered == normalPin) {
                            onStopRecording()
                        }
                    } else if (duressPin.isNotEmpty() && entered == duressPin) {
                        // Duress PIN: show decoy cancelled screen, silently alert responders!
                        // NEVER emits sendCancelAlert (Msg::Cancel) and NEVER stops RecordingService.
                        duressDecoyActive = true
                        com.bitaid.app.BitaidState.update { it.copy(duressEntered = true) }
                        onSendUpdate("duress", "Caller entered duress PIN (coerced cancel)")
                    } else if (normalPin.isEmpty() || entered == normalPin) {
                        // Normal-PIN cancel: stop local recording, keep caller role alive to settle.
                        onStopRecording()
                        snap.callerActiveCase?.let { cid ->
                            com.bitaid.app.NativeBridge.sendCancelAlert(cid, "caller safe")
                        }
                        com.bitaid.app.BitaidState.update { cur ->
                            val onScene = cur.callerOnSceneCount > 0
                            cur.copy(
                                callerCancelling = true,
                                callerResolved = onScene || cur.callerResolved,
                                statusDetail = when {
                                    onScene -> "Responders are on scene: they'll record what happened."
                                    cur.callerResponders > 0 -> "Cancelled — paying arrival bounty to ${cur.callerResponders} responder(s)"
                                    else -> "Cancelling alert..."
                                },
                            )
                        }
                    }
                }) {
                    Text("Confirm", color = BitaidDark, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showPinDialog = false }) { Text("Back", color = BitaidMuted) }
            },
        )
    }

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Surface(shape = RoundedCornerShape(99.dp), color = BitaidDark) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Box(modifier = Modifier.size(8.dp).clip(CircleShape).background(BitaidOrange))
                    Text("Alert sent $clock ago", color = BitaidBg, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                }
            }
            if (!snap.callerCancelling) {
                val onSceneCount = snap.callerOnSceneCount
                if (onSceneCount > 0) {
                    Surface(
                        shape = RoundedCornerShape(99.dp),
                        color = BitaidStatusGreen.copy(alpha = 0.16f),
                    ) {
                        Text(
                            text = "$onSceneCount responder${if (onSceneCount == 1) "" else "s"} on scene",
                            color = BitaidStatusGreen,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                        )
                    }
                }
            }
        }

        if (!snap.callerCancelling) {
            val onSceneCount = snap.callerOnSceneCount
            val actionTitle = if (onSceneCount > 0) {
                "I'm safe — end the case"
            } else {
                "I'm safe / stop"
            }
            val actionHint = when {
                onSceneCount > 0 -> "$onSceneCount responder${if (onSceneCount == 1) "" else "s"} on scene — ending opens the incident report and vote."
                snap.callerResponders > 0 -> "No responder here yet — pays the arrival bounty to ${snap.callerResponders} responder(s) who set out."
                else -> "Cancels the alert before any responder accepts."
            }
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 4.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                OutlinedButton(
                    onClick = {
                        if (normalPin.isEmpty() && duressPin.isEmpty()) {
                            onStopRecording()
                            snap.callerActiveCase?.let { cid ->
                                com.bitaid.app.NativeBridge.sendCancelAlert(cid, "caller safe")
                            }
                            com.bitaid.app.BitaidState.update { cur ->
                                val onScene = cur.callerOnSceneCount > 0
                                cur.copy(
                                    callerCancelling = true,
                                    callerResolved = onScene || cur.callerResolved,
                                    statusDetail = when {
                                        onScene -> "Responders are on scene: they'll record what happened."
                                        cur.callerResponders > 0 -> "Cancelled — paying arrival bounty to ${cur.callerResponders} responder(s)"
                                        else -> "Cancelling alert..."
                                    },
                                )
                            }
                        } else {
                            pinDialogMode = "cancel"
                            showPinDialog = true
                        }
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(52.dp),
                    shape = RoundedCornerShape(14.dp),
                    border = BorderStroke(2.dp, if (onSceneCount > 0) BitaidStatusGreen else BitaidRed),
                ) {
                    Text(
                        text = actionTitle,
                        color = if (onSceneCount > 0) BitaidStatusGreen else BitaidRed,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Bold,
                    )
                }
                Text(
                    text = actionHint,
                    color = BitaidMuted,
                    fontSize = 11.sp,
                    modifier = Modifier.padding(horizontal = 4.dp),
                )
            }
        }

        // Two-way tactical scene chat for the caller (same scene key as seated responders):
        // quick replies, free-text send, incoming responder messages & callback number.
        val activeCaseId = snap.callerActiveCase
        if (!activeCaseId.isNullOrBlank()) {
            var callerChatDraft by remember(activeCaseId) { mutableStateOf("") }
            val callerCtx = LocalContext.current
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                color = BitaidCard,
                border = BorderStroke(1.dp, BitaidBorder),
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text("Scene chat with responders", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                    if (!snap.sceneCallbackNumber.isNullOrBlank()) {
                        val cbNum = snap.sceneCallbackNumber
                        OutlinedButton(
                            onClick = {
                                val dial = android.content.Intent(
                                    android.content.Intent.ACTION_DIAL,
                                    android.net.Uri.parse("tel:${android.net.Uri.encode(cbNum)}"),
                                )
                                runCatching { callerCtx.startActivity(dial) }
                            },
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(1.5.dp, BitaidStatusGreen),
                        ) {
                            Text("Call responder ($cbNum)", color = BitaidStatusGreen, fontWeight = FontWeight.Bold)
                        }
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        listOf("I'm inside", "Door is open").forEach { quick ->
                            OutlinedButton(
                                onClick = {
                                    com.bitaid.app.NativeBridge.sendSceneCall(activeCaseId, "note", quick)
                                },
                                modifier = Modifier.weight(1f),
                                shape = RoundedCornerShape(10.dp),
                                border = BorderStroke(1.dp, BitaidBorder),
                            ) {
                                Text(quick, fontSize = 12.sp, color = BitaidDark)
                            }
                        }
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        listOf("They left", "I'm hurt").forEach { quick ->
                            OutlinedButton(
                                onClick = {
                                    com.bitaid.app.NativeBridge.sendSceneCall(activeCaseId, "note", quick)
                                },
                                modifier = Modifier.weight(1f),
                                shape = RoundedCornerShape(10.dp),
                                border = BorderStroke(1.dp, BitaidBorder),
                            ) {
                                Text(quick, fontSize = 12.sp, color = BitaidDark)
                            }
                        }
                    }
                    val visibleMsgs = snap.sceneMessages.filterNot { it.kind == "pos" }.takeLast(12)
                    if (visibleMsgs.isNotEmpty()) {
                        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            visibleMsgs.forEach { m ->
                                Text(
                                    text = "${m.sender.take(6)}… (${m.kind}): ${m.body}",
                                    fontSize = 12.sp,
                                    color = BitaidDark,
                                )
                            }
                        }
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        OutlinedTextField(
                            value = callerChatDraft,
                            onValueChange = { callerChatDraft = it },
                            placeholder = { Text("Message seated responders…", fontSize = 12.sp) },
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                        Button(
                            onClick = {
                                val msg = callerChatDraft.trim()
                                if (msg.isNotEmpty()) {
                                    com.bitaid.app.NativeBridge.sendSceneCall(activeCaseId, "note", msg)
                                    callerChatDraft = ""
                                }
                            },
                            shape = RoundedCornerShape(12.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = BitaidOrange,
                                contentColor = BitaidAlwaysDark,
                            ),
                        ) {
                            Text("Send", fontWeight = FontWeight.Bold)
                        }
                    }
                }
            }
        }

        if (snap.seatPositions.isNotEmpty()) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                color = BitaidCard,
                border = BorderStroke(1.dp, BitaidBorder),
            ) {
                Column(
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Text(
                        "Live responder positions",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = BitaidDark,
                    )
                    val callerFix = snap.location
                    snap.seatPositions.values.forEachIndexed { idx, sp ->
                        val distLabel = if (callerFix != null) {
                            val d = haversineMeters(callerFix.lat, callerFix.lon, sp.lat, sp.lon).toInt()
                            val mins = (d / 85.0).toInt().coerceAtLeast(1)
                            if (d <= 150) "On scene (~$d m)" else "$d m · ~$mins min"
                        } else {
                            "%.4f, %.4f (±%.0f m)".format(sp.lat, sp.lon, sp.accuracyM)
                        }
                        Text(
                            text = "Seat ${idx + 1} (${sp.sender.take(6)}…) · $distLabel",
                            fontSize = 12.sp,
                            color = BitaidMuted,
                        )
                    }
                }
            }
        }

        // Help is coming header (or cancelling settlement banner)
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(18.dp),
            color = BitaidCard,
            border = BorderStroke(1.dp, BitaidBorder),
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    when {
                        snap.callerResolved -> "Responders are on scene: they'll record what happened."
                        snap.callerCancelling -> "Cancelled — settling"
                        snap.callerOnSceneCount > 0 -> "Help is here"
                        else -> "Help is coming"
                    },
                    fontSize = 22.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = BitaidDark,
                )
                Text(
                    if (snap.callerCancelling) {
                        if (snap.callerResponders > 0) {
                            "Paying the arrival bounty to ${snap.callerResponders} responder(s); keeping the app open until settlement completes."
                        } else {
                            "Cancelling alert before any responder accepted..."
                        }
                    } else if (snap.callerOnSceneCount > 0) {
                        val away = (snap.callerResponders - snap.callerOnSceneCount).coerceAtLeast(0)
                        "${snap.callerOnSceneCount} responder(s) on scene" +
                            (if (away > 0) ", $away on the way" else "")
                    } else if (snap.callerResponders > 0) {
                        "${snap.callerResponders} responder(s) confirmed and on the way"
                    } else {
                        "Alert broadcast — waiting for responders to confirm"
                    },
                    fontSize = 14.sp,
                    color = BitaidMuted,
                )
                val rec = snap.recording
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Box(
                            modifier = Modifier
                                .size(8.dp)
                                .clip(CircleShape)
                                .background(
                                    when {
                                        rec.active -> BitaidRed
                                        !rec.error.isNullOrBlank() -> BitaidOrange
                                        else -> BitaidMuted
                                    },
                                ),
                        )
                        Text(
                            text = when {
                                rec.active -> "Recording (${rec.modeLabel.ifBlank { "local" }})"
                                !rec.error.isNullOrBlank() -> rec.error
                                else -> "Not recording"
                            },
                            fontSize = 12.sp,
                            fontWeight = if (rec.active) FontWeight.SemiBold else FontWeight.Normal,
                            color = if (rec.active) BitaidDark else BitaidMuted,
                        )
                    }
                    if (rec.active && !snap.callerCancelling) {
                        Text(
                            text = "Stop",
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = BitaidMuted,
                            modifier = Modifier
                                .clickable {
                                    if (normalPin.isEmpty()) {
                                        onStopRecording()
                                    } else {
                                        pinDialogMode = "stop_rec"
                                        showPinDialog = true
                                    }
                                }
                                .padding(horizontal = 6.dp, vertical = 2.dp),
                        )
                    }
                }
                val totalChunks = rec.chunksUploaded + rec.chunksPending
                if (totalChunks > 0) {
                    Text(
                        text = if (rec.chunksPending == 0) {
                            "BCAEN: ${rec.chunksUploaded}/$totalChunks chunks synced"
                        } else {
                            "BCAEN: ${rec.chunksUploaded}/$totalChunks chunks (retrying weak link…)"
                        },
                        fontSize = 11.sp,
                        color = BitaidMuted,
                    )
                }
            }
        }

        // Optional one-tap state emergency dial button (if user opted in via Settings)
        if (stateEmergencyNumber.isNotBlank() && !snap.callerCancelling) {
            val callLabel = stateEmergencyLabel.ifBlank { stateEmergencyNumber }
            val suffix = if (snap.recording.active) "Bitaid stays recording" else "Bitaid keeps your alert live"
            Button(
                onClick = onCallStateEmergency,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(52.dp),
                shape = RoundedCornerShape(14.dp),
                colors = ButtonDefaults.buttonColors(containerColor = BitaidRed, contentColor = Color.White),
            ) {
                Text(
                    text = "Call $callLabel ($stateEmergencyNumber) — $suffix",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Bold,
                )
            }
        }

        // 2-page visual icon-tile triage grid (double-tap confirmation: misstap-proof)
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(20.dp),
            color = BitaidCard,
            border = BorderStroke(1.dp, BitaidBorder),
        ) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Tap twice to flag what applies",
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = BitaidOrange,
                        )
                        Text(
                            text = "Ignore the rest — responders see flagged items live.",
                            fontSize = 11.sp,
                            color = BitaidMuted,
                        )
                    }
                }

                // 2-page switcher: Situation / Context
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    listOf(0 to "1 · Situation", 1 to "2 · Context").forEach { (pg, label) ->
                        val sel = triagePage == pg
                        OutlinedButton(
                            onClick = { triagePage = pg },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.5.dp, if (sel) BitaidOrange else BitaidBorder),
                            colors = ButtonDefaults.outlinedButtonColors(
                                containerColor = if (sel) BitaidOrange.copy(alpha = 0.14f) else Color.Transparent,
                            ),
                        ) {
                            Text(
                                text = label,
                                fontSize = 12.sp,
                                fontWeight = if (sel) FontWeight.Bold else FontWeight.Medium,
                                color = BitaidDark,
                            )
                        }
                    }
                }

                // 2-column grid of large icon tiles
                val pageTiles = TRIAGE_TILES.filter { it.page == triagePage }
                val rows = pageTiles.chunked(2)
                rows.forEach { pair ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        pair.forEach { tile ->
                            val isSent = sentTileIds.contains(tile.id)
                            val isArmed = armedTileId == tile.id && !isSent
                            val accent = if (tile.urgent) BitaidRed else BitaidOrange
                            val tileBg = when {
                                isSent -> accent
                                isArmed -> accent.copy(alpha = 0.18f)
                                else -> BitaidBg
                            }
                            val tileBorder = when {
                                isSent -> accent
                                isArmed -> accent
                                else -> BitaidBorder
                            }
                            val contentTint = if (isSent) Color.White else if (tile.urgent) BitaidRed else BitaidOrange
                            val textColor = if (isSent) Color.White else BitaidDark

                            Surface(
                                modifier = Modifier
                                    .weight(1f)
                                    .height(98.dp)
                                    .clip(RoundedCornerShape(16.dp))
                                    .clickable {
                                        if (isSent) {
                                            // Already sent — ignore accidental extra taps
                                        } else if (isArmed) {
                                            armedTileId = null
                                            sentTileIds = sentTileIds + tile.id
                                            answered.add(tile.label to "sent")
                                            onSendUpdate("poll", tile.payload)
                                        } else {
                                            armedTileId = tile.id
                                        }
                                    },
                                shape = RoundedCornerShape(16.dp),
                                color = tileBg,
                                border = BorderStroke(if (isArmed || isSent) 2.dp else 1.dp, tileBorder),
                            ) {
                                Column(
                                    modifier = Modifier
                                        .fillMaxSize()
                                        .padding(horizontal = 8.dp, vertical = 10.dp),
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                    verticalArrangement = Arrangement.Center,
                                ) {
                                    TriageTileIcon(
                                        tileId = tile.id,
                                        color = contentTint,
                                        size = 30.dp,
                                    )
                                    Spacer(Modifier.height(6.dp))
                                    Text(
                                        text = when {
                                            isSent -> "✓ ${tile.label}"
                                            isArmed -> "Tap again"
                                            else -> tile.label
                                        },
                                        fontSize = 12.sp,
                                        fontWeight = if (isArmed || isSent) FontWeight.Bold else FontWeight.SemiBold,
                                        color = textColor,
                                        textAlign = TextAlign.Center,
                                        maxLines = 2,
                                    )
                                }
                            }
                        }
                        if (pair.size == 1) {
                            Spacer(Modifier.weight(1f))
                        }
                    }
                }

                if (answered.isNotEmpty()) {
                    HorizontalDivider(color = BitaidBorder)
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        answered.forEach { (k, v) ->
                            Surface(shape = RoundedCornerShape(99.dp), color = BitaidSubtleFill) {
                                Text(
                                    text = if (v == "sent") "✓ $k" else "$k: $v",
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Medium,
                                    color = BitaidDark,
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                                )
                            }
                        }
                    }
                }
            }
        }

        // Opt-in off-Tor callback number share (seated responders only; never on alert or coord room)
        var callbackShared by remember { mutableStateOf(false) }
        if (callerCallbackNumber.isNotBlank() && !snap.callerCancelling && snap.callerActiveCase != null) {
            OutlinedButton(
                onClick = {
                    if (!callbackShared) {
                        snap.callerActiveCase?.let { cid ->
                            com.bitaid.app.NativeBridge.sendSceneCall(cid, "callback", callerCallbackNumber.trim())
                            callbackShared = true
                            answered.add("Callback" to "shared (seated only)")
                        }
                    }
                },
                enabled = !callbackShared,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                border = BorderStroke(1.5.dp, if (callbackShared) BitaidGreen else BitaidOrange),
            ) {
                Text(
                    text = if (callbackShared) {
                        "✓ Callback shared with seated responders (off-Tor)"
                    } else {
                        "📞 Share my number ($callerCallbackNumber) with seated units · off-Tor"
                    },
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = if (callbackShared) BitaidGreen else BitaidDark,
                )
            }
        } else if (callerCallbackNumber.isBlank() && !snap.callerCancelling && snap.callerActiveCase != null) {
            Text(
                text = "Add a callback number in Settings to let responders call you.",
                fontSize = 12.sp,
                color = BitaidMuted,
            )
        }

        // Playable responder voice replies received on the tactical scene channel
        if (snap.sceneVoices.isNotEmpty() && !snap.callerCancelling) {
            val ctxPlay = androidx.compose.ui.platform.LocalContext.current
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                color = BitaidCard,
                border = BorderStroke(1.dp, BitaidBorder),
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Responder voice replies", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = BitaidOrange)
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        snap.sceneVoices.takeLast(6).forEach { v ->
                            OutlinedButton(
                                onClick = { com.bitaid.app.SceneVoiceRecorder.playBase64(ctxPlay, v.audioB64) },
                                shape = RoundedCornerShape(99.dp),
                                border = BorderStroke(1.dp, BitaidOrange),
                            ) {
                                Text("▶ ${v.sender.take(6)} (${v.secs}s)", fontSize = 11.sp, color = BitaidDark)
                            }
                        }
                    }
                }
            }
        }

        // Bottom quick actions: Real PTT voice clip (<=15s) + Send photo (15 s cooldown) + Type
        val ctx = androidx.compose.ui.platform.LocalContext.current
        var pttRecording by remember { mutableStateOf(false) }
        var pttStartMs by remember { mutableLongStateOf(0L) }
        val pttSecs = if (pttRecording && tick >= 0) {
            ((System.currentTimeMillis() - pttStartMs).coerceAtLeast(0L) / 1000L).coerceAtMost(15L)
        } else {
            0L
        }
        LaunchedEffect(pttRecording) {
            if (pttRecording) {
                delay(15_000L)
                if (pttRecording) {
                    pttRecording = false
                    snap.callerActiveCase?.let { cid ->
                        val s = com.bitaid.app.SceneVoiceRecorder.stopAndSend(cid)
                        if (s > 0) answered.add("Voice" to "${s}s sent")
                    }
                }
            }
        }
        var lastPhotoTapMs by remember { mutableLongStateOf(0L) }
        val photoCooldownSecs = if (lastPhotoTapMs > 0L && tick >= 0) {
            (15L - ((System.currentTimeMillis() - lastPhotoTapMs).coerceAtLeast(0L) / 1000L)).coerceAtLeast(0L)
        } else {
            0L
        }
        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(
                onClick = {
                    val cid = snap.callerActiveCase ?: return@Button
                    if (!pttRecording) {
                        if (com.bitaid.app.SceneVoiceRecorder.start(ctx)) {
                            pttStartMs = System.currentTimeMillis()
                            pttRecording = true
                        }
                    } else {
                        pttRecording = false
                        val s = com.bitaid.app.SceneVoiceRecorder.stopAndSend(cid)
                        if (s > 0) answered.add("Voice" to "${s}s sent")
                    }
                },
                modifier = Modifier
                    .weight(1.4f)
                    .height(56.dp),
                shape = RoundedCornerShape(16.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (pttRecording) BitaidRed else BitaidOrange,
                    contentColor = if (pttRecording) Color.White else BitaidAlwaysDark,
                ),
            ) {
                Text(
                    text = if (pttRecording) "⏹ Send (${pttSecs}s)" else "🎙 Talk",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                )
            }
            if (snap.recording.active && !snap.callerCancelling) {
                var photoLens by remember { mutableStateOf("back") }
                val ready = photoCooldownSecs == 0L
                OutlinedButton(
                    onClick = {
                        lastPhotoTapMs = System.currentTimeMillis()
                        com.bitaid.app.RecordingService.snapStill(ctx, photoLens)
                        answered.add("Photo ($photoLens)" to "sent")
                    },
                    enabled = ready,
                    modifier = Modifier
                        .weight(1.1f)
                        .height(56.dp),
                    shape = RoundedCornerShape(16.dp),
                    border = BorderStroke(2.dp, if (ready) BitaidOrange else BitaidBorder),
                ) {
                    Text(
                        text = if (ready) "📷 ${if (photoLens == "front") "Front" else "Photo"}" else "📷 ${photoCooldownSecs}s",
                        color = if (ready) BitaidOrange else BitaidMuted,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1,
                    )
                }
                OutlinedButton(
                    onClick = { photoLens = if (photoLens == "back") "front" else "back" },
                    modifier = Modifier.height(56.dp),
                    shape = RoundedCornerShape(16.dp),
                    border = BorderStroke(1.5.dp, BitaidBorder),
                    contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 10.dp),
                ) {
                    Text("🔄", fontSize = 16.sp)
                }
            }
            OutlinedButton(
                onClick = { showTypeDialog = true },
                modifier = Modifier
                    .weight(1f)
                    .height(56.dp),
                shape = RoundedCornerShape(16.dp),
                border = BorderStroke(2.dp, BitaidDark),
            ) {
                Text("Type", color = BitaidDark, fontSize = 14.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
            }
        }
    }
}

internal fun formatSats(v: Long): String = "%,d".format(v)

private fun formatCompactSats(v: Long): String = when {
    v >= 1_000_000L -> "%.1fM".format(v / 1_000_000.0)
    v >= 1_000L -> "${v / 1_000L}k"
    else -> "$v"
}

@Composable
private fun TriageTileIcon(
    tileId: String,
    color: Color,
    size: Dp,
) {
    Canvas(modifier = Modifier.size(size)) {
        val s = this.size.minDimension / 24f
        val st = Stroke(width = 2.1f * s, cap = StrokeCap.Round, join = StrokeJoin.Round)
        when (tileId) {
            "armed" -> {
                // Warning triangle with exclamation
                val p = Path().apply {
                    moveTo(12f * s, 3f * s)
                    lineTo(21f * s, 20f * s)
                    lineTo(3f * s, 20f * s)
                    close()
                }
                drawPath(p, color = color, style = st)
                drawLine(color, Offset(12f * s, 9f * s), Offset(12f * s, 14f * s), strokeWidth = 2.2f * s, cap = StrokeCap.Round)
                drawCircle(color, radius = 1.2f * s, center = Offset(12f * s, 17f * s))
            }
            "here" -> {
                // Person silhouette + alert dot
                drawCircle(color, radius = 3.5f * s, center = Offset(10f * s, 7f * s), style = st)
                val body = Path().apply {
                    moveTo(4f * s, 20f * s)
                    cubicTo(4f * s, 14.5f * s, 16f * s, 14.5f * s, 16f * s, 20f * s)
                }
                drawPath(body, color = color, style = st)
                drawLine(color, Offset(19.5f * s, 5f * s), Offset(19.5f * s, 11f * s), strokeWidth = 2.2f * s, cap = StrokeCap.Round)
                drawCircle(color, radius = 1.2f * s, center = Offset(19.5f * s, 14.5f * s))
            }
            "multiple" -> {
                // Two persons side by side
                drawCircle(color, radius = 3f * s, center = Offset(8.5f * s, 7.5f * s), style = st)
                drawCircle(color, radius = 2.8f * s, center = Offset(16f * s, 8.5f * s), style = st)
                val b1 = Path().apply {
                    moveTo(3f * s, 20f * s)
                    cubicTo(3f * s, 14.5f * s, 14f * s, 14.5f * s, 14f * s, 20f * s)
                }
                val b2 = Path().apply {
                    moveTo(13.5f * s, 20f * s)
                    cubicTo(14.5f * s, 15.5f * s, 21f * s, 15.5f * s, 21f * s, 20f * s)
                }
                drawPath(b1, color = color, style = st)
                drawPath(b2, color = color, style = st)
            }
            "medical" -> {
                // Medical cross inside rounded box
                drawRoundRect(
                    color = color,
                    topLeft = Offset(3f * s, 3f * s),
                    size = Size(18f * s, 18f * s),
                    cornerRadius = androidx.compose.ui.geometry.CornerRadius(4f * s, 4f * s),
                    style = st,
                )
                drawLine(color, Offset(12f * s, 7.5f * s), Offset(12f * s, 16.5f * s), strokeWidth = 2.8f * s, cap = StrokeCap.Round)
                drawLine(color, Offset(7.5f * s, 12f * s), Offset(16.5f * s, 12f * s), strokeWidth = 2.8f * s, cap = StrokeCap.Round)
            }
            "fire" -> {
                // Flame
                val flame = Path().apply {
                    moveTo(12f * s, 2.5f * s)
                    cubicTo(17f * s, 7.5f * s, 19.5f * s, 11.5f * s, 18f * s, 16.5f * s)
                    cubicTo(16.8f * s, 20f * s, 14f * s, 21.5f * s, 12f * s, 21.5f * s)
                    cubicTo(9.5f * s, 21.5f * s, 6.5f * s, 19.5f * s, 6f * s, 15.5f * s)
                    cubicTo(5.5f * s, 12f * s, 7.8f * s, 9.5f * s, 9f * s, 8.5f * s)
                    cubicTo(9f * s, 11f * s, 10.5f * s, 11.5f * s, 11.5f * s, 9.5f * s)
                    cubicTo(12.2f * s, 7.5f * s, 12f * s, 4.5f * s, 12f * s, 2.5f * s)
                    close()
                }
                drawPath(flame, color = color, style = st)
            }
            "intruder" -> {
                // Shield + padlock
                val shield = Path().apply {
                    moveTo(12f * s, 2.5f * s)
                    lineTo(19.5f * s, 5.5f * s)
                    lineTo(19.5f * s, 12f * s)
                    cubicTo(19.5f * s, 16.8f * s, 16f * s, 20f * s, 12f * s, 21.5f * s)
                    cubicTo(8f * s, 20f * s, 4.5f * s, 16.8f * s, 4.5f * s, 12f * s)
                    lineTo(4.5f * s, 5.5f * s)
                    close()
                }
                drawPath(shield, color = color, style = st)
                drawRoundRect(
                    color = color,
                    topLeft = Offset(9f * s, 11f * s),
                    size = Size(6f * s, 5f * s),
                    cornerRadius = androidx.compose.ui.geometry.CornerRadius(1.2f * s, 1.2f * s),
                    style = st,
                )
                val arc = Path().apply {
                    moveTo(10f * s, 11f * s)
                    lineTo(10f * s, 9.2f * s)
                    cubicTo(10f * s, 7.5f * s, 14f * s, 7.5f * s, 14f * s, 9.2f * s)
                    lineTo(14f * s, 11f * s)
                }
                drawPath(arc, color = color, style = st)
            }
            "following" -> {
                // Eye watching
                val eye = Path().apply {
                    moveTo(2.5f * s, 12f * s)
                    cubicTo(6f * s, 6.5f * s, 18f * s, 6.5f * s, 21.5f * s, 12f * s)
                    cubicTo(18f * s, 17.5f * s, 6f * s, 17.5f * s, 2.5f * s, 12f * s)
                    close()
                }
                drawPath(eye, color = color, style = st)
                drawCircle(color, radius = 3f * s, center = Offset(12f * s, 12f * s), style = st)
            }
            "assist" -> {
                // Beacon / siren
                val dome = Path().apply {
                    moveTo(6.5f * s, 17f * s)
                    lineTo(7.5f * s, 11f * s)
                    cubicTo(8f * s, 7.5f * s, 16f * s, 7.5f * s, 16.5f * s, 11f * s)
                    lineTo(17.5f * s, 17f * s)
                    close()
                }
                drawPath(dome, color = color, style = st)
                drawLine(color, Offset(4.5f * s, 20f * s), Offset(19.5f * s, 20f * s), strokeWidth = 2.2f * s, cap = StrokeCap.Round)
                drawLine(color, Offset(12f * s, 3f * s), Offset(12f * s, 5.5f * s), strokeWidth = 2f * s, cap = StrokeCap.Round)
                drawLine(color, Offset(4.5f * s, 6.5f * s), Offset(6.5f * s, 8f * s), strokeWidth = 2f * s, cap = StrokeCap.Round)
                drawLine(color, Offset(19.5f * s, 6.5f * s), Offset(17.5f * s, 8f * s), strokeWidth = 2f * s, cap = StrokeCap.Round)
            }
            "indoors" -> {
                // House
                val roof = Path().apply {
                    moveTo(3f * s, 11.5f * s)
                    lineTo(12f * s, 4f * s)
                    lineTo(21f * s, 11.5f * s)
                }
                drawPath(roof, color = color, style = st)
                val walls = Path().apply {
                    moveTo(6f * s, 10f * s)
                    lineTo(6f * s, 20f * s)
                    lineTo(18f * s, 20f * s)
                    lineTo(18f * s, 10f * s)
                }
                drawPath(walls, color = color, style = st)
            }
            "outdoors" -> {
                // Map pin
                val pin = Path().apply {
                    moveTo(12f * s, 21f * s)
                    cubicTo(12f * s, 21f * s, 18.5f * s, 14.5f * s, 18.5f * s, 9.8f * s)
                    cubicTo(18.5f * s, 6f * s, 15.6f * s, 3.2f * s, 12f * s, 3.2f * s)
                    cubicTo(8.4f * s, 3.2f * s, 5.5f * s, 6f * s, 5.5f * s, 9.8f * s)
                    cubicTo(5.5f * s, 14.5f * s, 12f * s, 21f * s, 12f * s, 21f * s)
                    close()
                }
                drawPath(pin, color = color, style = st)
                drawCircle(color, radius = 2.3f * s, center = Offset(12f * s, 9.8f * s), style = st)
            }
            "vehicle" -> {
                // Car front/side
                val body = Path().apply {
                    moveTo(4f * s, 13f * s)
                    lineTo(6.5f * s, 7.5f * s)
                    lineTo(17.5f * s, 7.5f * s)
                    lineTo(20f * s, 13f * s)
                    lineTo(20f * s, 18f * s)
                    lineTo(4f * s, 18f * s)
                    close()
                }
                drawPath(body, color = color, style = st)
                drawCircle(color, radius = 1.6f * s, center = Offset(7.5f * s, 15.5f * s))
                drawCircle(color, radius = 1.6f * s, center = Offset(16.5f * s, 15.5f * s))
            }
            "moving" -> {
                // Forward chevrons
                val c1 = Path().apply {
                    moveTo(5f * s, 6f * s)
                    lineTo(11f * s, 12f * s)
                    lineTo(5f * s, 18f * s)
                }
                val c2 = Path().apply {
                    moveTo(13f * s, 6f * s)
                    lineTo(19f * s, 12f * s)
                    lineTo(13f * s, 18f * s)
                }
                drawPath(c1, color = color, style = st)
                drawPath(c2, color = color, style = st)
            }
            "silent" -> {
                // Muted microphone
                drawRoundRect(
                    color = color,
                    topLeft = Offset(9f * s, 4f * s),
                    size = Size(6f * s, 10f * s),
                    cornerRadius = androidx.compose.ui.geometry.CornerRadius(3f * s, 3f * s),
                    style = st,
                )
                drawLine(color, Offset(12f * s, 17f * s), Offset(12f * s, 20.5f * s), strokeWidth = 2.1f * s, cap = StrokeCap.Round)
                drawLine(color, Offset(4f * s, 4f * s), Offset(20f * s, 20f * s), strokeWidth = 2.2f * s, cap = StrokeCap.Round)
            }
            else -> {
                // Left / exit arrow
                drawLine(color, Offset(5f * s, 12f * s), Offset(19f * s, 12f * s), strokeWidth = 2.2f * s, cap = StrokeCap.Round)
                val head = Path().apply {
                    moveTo(13.5f * s, 6.5f * s)
                    lineTo(19f * s, 12f * s)
                    lineTo(13.5f * s, 17.5f * s)
                }
                drawPath(head, color = color, style = st)
            }
        }
    }
}

/** An alert's recording that goes on after the alert ended, with the way to stop it (normal PIN, if one is set).
 *  The duress PIN looks as if it stopped it. */
@Composable
internal fun KeptRecordingCard(note: String, normalPin: String, duressPin: String, onStop: () -> Unit) {
    var asking by remember { mutableStateOf(false) }
    var pin by remember { mutableStateOf("") }
    if (asking) {
        AlertDialog(
            onDismissRequest = { asking = false; pin = "" },
            containerColor = BitaidCard,
            titleContentColor = BitaidDark,
            textContentColor = BitaidDark,
            title = { Text("Stop recording", color = BitaidDark) },
            text = {
                OutlinedTextField(
                    value = pin,
                    onValueChange = { pin = it },
                    singleLine = true,
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                    placeholder = { Text("PIN", color = BitaidMuted) },
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    val entered = pin.trim()
                    pin = ""
                    asking = false
                    if (duressPin.isNotEmpty() && entered == duressPin) {
                        com.bitaid.app.BitaidState.update { it.copy(duressEntered = true) }
                    } else if (entered == normalPin) {
                        onStop()
                    }
                }) {
                    Text("Confirm", color = BitaidDark, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { asking = false; pin = "" }) { Text("Back", color = BitaidMuted) }
            },
        )
    }
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        color = BitaidCard,
        border = BorderStroke(1.5.dp, BitaidRed),
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Still recording", fontSize = 18.sp, fontWeight = FontWeight.Bold, color = BitaidRed)
            Text(
                (note + " This phone keeps recording until you stop it. New clips stay on this phone only.").trim(),
                fontSize = 14.sp,
                color = BitaidDark,
            )
            OutlinedButton(
                onClick = { if (normalPin.isEmpty()) onStop() else asking = true },
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.5.dp, BitaidRed),
            ) {
                Text("Stop recording", color = BitaidDark, fontWeight = FontWeight.SemiBold)
            }
        }
    }
}
