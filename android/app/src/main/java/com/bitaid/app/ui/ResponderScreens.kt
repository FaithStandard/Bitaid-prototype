package com.bitaid.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.bitaid.app.AlertPrompt
import com.bitaid.app.AppSnapshot
import com.bitaid.app.ServiceStatus
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin
import kotlin.math.sqrt

/**
 * Responder home screen matching `design/ResponderHome.dc.html`, with zero live responder
 * counts per cell (Specification section 14.2: responders never announce themselves).
 */
@Composable
fun ResponderHomeBody(
    snap: AppSnapshot,
    form: AppFormState,
    needsBatteryExemption: Boolean,
    onRequestBatteryExemption: () -> Unit,
    onToggleDuty: (Boolean) -> Unit,
    onChangeReachM: (Long) -> Unit,
    onOpenAutoSettings: () -> Unit,
    onAcceptAlert: (AlertPrompt) -> Unit,
    onDeclineAlert: (AlertPrompt) -> Unit,
    onOpenMaps: (Double, Double) -> Unit,
    onSubmitVote: (String, List<String>, Boolean, Boolean) -> Unit,
) {
    val onDuty = snap.status == ServiceStatus.ON_DUTY ||
        snap.status == ServiceStatus.ACTIVE_CASE ||
        snap.status == ServiceStatus.CONNECTING ||
        snap.status == ServiceStatus.BOOTSTRAPPING_TOR

    val reachM = (form.reachM.trim().toLongOrNull() ?: 1500L).coerceIn(250L, 50_000L)
    val autoMaxM = (form.maxDistanceM.trim().toLongOrNull() ?: 1000L).coerceAtLeast(100L)
    var showReachPicker by remember { mutableStateOf(false) }

    if (showReachPicker) {
        val presets = listOf(500L, 1_500L, 3_000L, 5_000L, 10_000L)
        AlertDialog(
            onDismissRequest = { showReachPicker = false },
            containerColor = BitaidCard,
            titleContentColor = BitaidDark,
            textContentColor = BitaidDark,
            title = { Text("Listening reach", color = BitaidDark, fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "How far around you this phone listens for alerts while on duty. Takes effect next time you go on duty.",
                        fontSize = 13.sp,
                        color = BitaidMuted,
                    )
                    presets.forEach { preset ->
                        val selected = reachM == preset
                        OutlinedButton(
                            onClick = {
                                onChangeReachM(preset)
                                showReachPicker = false
                            },
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(1.5.dp, if (selected) BitaidOrange else BitaidBorder),
                            colors = ButtonDefaults.outlinedButtonColors(
                                containerColor = if (selected) BitaidOrange.copy(alpha = 0.14f) else Color.Transparent,
                            ),
                        ) {
                            Text(
                                text = formatDistanceLabel(preset),
                                color = BitaidDark,
                                fontWeight = if (selected) FontWeight.Bold else FontWeight.Normal,
                            )
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    showReachPicker = false
                    onOpenAutoSettings()
                }) {
                    Text("Auto-accept settings", color = BitaidOrange, fontWeight = FontWeight.SemiBold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showReachPicker = false }) {
                    Text("Close", color = BitaidMuted)
                }
            },
        )
    }

    // Area header + auto-accept pill (design/ResponderHome.dc.html)
    val areaTitle = when (snap.status) {
        ServiceStatus.ON_DUTY -> "On duty"
        ServiceStatus.ACTIVE_CASE -> "Responding"
        ServiceStatus.CONNECTING, ServiceStatus.BOOTSTRAPPING_TOR -> "Connecting..."
        ServiceStatus.FAULT -> "Needs attention"
        else -> "Off duty"
    }
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column {
            Text("Your area", fontSize = 13.sp, color = BitaidMuted)
            Text(areaTitle, fontSize = 24.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
        }
        Surface(
            modifier = Modifier
                .clip(RoundedCornerShape(99.dp))
                .clickable { onOpenAutoSettings() },
            shape = RoundedCornerShape(99.dp),
            color = BitaidDark,
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(8.dp)
                        .clip(CircleShape)
                        .background(if (form.autoAccept) BitaidOrange else BitaidMuted),
                )
                Text(
                    text = if (form.autoAccept) "Auto within ${formatDistanceLabel(autoMaxM)}" else "Auto: off",
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = BitaidBg,
                )
            }
        }
    }

    // Duty toggle card
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        color = BitaidCard,
        border = BorderStroke(1.dp, BitaidBorder),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 18.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text("Go on duty", fontSize = 16.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                Text(
                    "While on duty, alerts within ${formatDistanceLabel(reachM)} reach this phone even with the screen off.",
                    fontSize = 13.sp,
                    color = BitaidMuted,
                )
            }
            Switch(
                checked = onDuty,
                onCheckedChange = onToggleDuty,
                colors = SwitchDefaults.colors(checkedTrackColor = BitaidOrange),
            )
        }
    }

    if (needsBatteryExemption) {
        OutlinedButton(
            onClick = onRequestBatteryExemption,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
            border = BorderStroke(1.5.dp, BitaidOrange),
        ) {
            Text("Keep running with the screen off", color = BitaidDark, fontWeight = FontWeight.Medium)
        }
    }

    // Active emergency cards stay above the reach map so they never sit below the fold
    snap.alert?.let { a ->
        IncomingAlertCard(
            alert = a,
            fiatQuote = snap.fiatQuote,
            onGo = { onAcceptAlert(a) },
            onPass = { onDeclineAlert(a) },
        )
    }

    snap.location?.let { loc ->
        val isDark = LocalBitaidPalette.current.isDark
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(18.dp),
            color = if (isDark) Color(0xFF1B3320) else Color(0xFFE8F5E9),
            border = BorderStroke(1.dp, if (isDark) Color(0xFF386641) else Color(0xFFA5D6A7)),
        ) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("Verified location", fontSize = 16.sp, fontWeight = FontWeight.Bold, color = BitaidDark)
                Text("lat=${loc.lat}, lon=${loc.lon}", fontSize = 13.sp, color = BitaidMuted, fontFamily = FontFamily.Monospace)
                Button(
                    onClick = { onOpenMaps(loc.lat, loc.lon) },
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = BitaidDark, contentColor = BitaidBg),
                ) {
                    Text("Open in Maps", fontWeight = FontWeight.SemiBold)
                }
                if (snap.callerUpdates.isNotEmpty()) {
                    HorizontalDivider(color = Color(0xFFA5D6A7))
                    Text("Live updates from caller", fontSize = 13.sp, fontWeight = FontWeight.Bold, color = BitaidDark)
                    snap.callerUpdates.forEach { upd ->
                        val isDuress = upd.startsWith("DURESS:")
                        Text(
                            text = "• $upd",
                            fontSize = 13.sp,
                            fontWeight = if (isDuress) FontWeight.Bold else FontWeight.Normal,
                            color = if (isDuress) BitaidRed else BitaidDark,
                        )
                    }
                }
            }
        }
    }

    snap.ballotDue?.let { bp ->
        BallotDueCard(prompt = bp, onSubmitVote = onSubmitVote)
    }

    // Hex reach map card (design/ResponderHome.dc.html — strictly NO live responder counts)
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(20.dp))
            .clickable { showReachPicker = true },
        shape = RoundedCornerShape(20.dp),
        color = BitaidCard,
        border = BorderStroke(1.dp, BitaidBorder),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(top = 10.dp, bottom = 10.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            ResponderReachHexCanvas(
                onDuty = onDuty,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(260.dp)
                    .clipToBounds(),
            )
            val cellNote = if (onDuty && snap.listeningCells > 0) {
                " Listening on ${snap.listeningCells} cells."
            } else {
                ""
            }
            Text(
                text = "Dashed ring: your reach, ${formatDistanceLabel(reachM)}.$cellNote Tap to change.",
                fontSize = 12.sp,
                color = BitaidMuted,
                textAlign = TextAlign.Center,
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 4.dp),
            )
        }
    }

    // Historical weekly stats within reach (design/ResponderHome.dc.html)
    Text(
        text = "This week within your reach",
        fontSize = 16.sp,
        fontWeight = FontWeight.SemiBold,
        color = BitaidDark,
        modifier = Modifier.padding(top = 4.dp),
    )
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        WeeklyStatCard(value = "–", label = "alerts", modifier = Modifier.weight(1f))
        WeeklyStatCard(value = "–", label = "sats, median offer", modifier = Modifier.weight(1f))
        WeeklyStatCard(value = "–", label = "first arrival", modifier = Modifier.weight(1f))
    }
    Text(
        text = "Historical stats from settled cases appear here once available.",
        fontSize = 11.sp,
        color = BitaidMuted,
    )
}

@Composable
private fun WeeklyStatCard(
    value: String,
    label: String,
    modifier: Modifier = Modifier,
) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(14.dp),
        color = BitaidCard,
        border = BorderStroke(1.dp, BitaidBorder),
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            Text(value, fontSize = 20.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
            Text(label, fontSize = 12.sp, lineHeight = 16.sp, color = BitaidMuted)
        }
    }
}

@Composable
private fun ResponderReachHexCanvas(
    onDuty: Boolean,
    modifier: Modifier = Modifier,
) {
    val palette = LocalBitaidPalette.current
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val cx = w * 0.5f
        val cy = h * 0.5f

        val hexR = 32.dp.toPx()
        val dx = sqrt(3f) * hexR
        val dy = 1.5f * hexR

        val outerFill = palette.hexOuterFill
        val outerStroke = palette.hexOuterStroke
        val ringFill = palette.hexRingFill
        val ringStroke = palette.hexRingStroke
        val centerFill = if (onDuty) palette.hexCenterFill else palette.subtle
        val centerStroke = if (onDuty) BitaidOrange else palette.muted

        fun drawHex(hx: Float, hy: Float, fill: Color, stroke: Color, strokePx: Float) {
            val path = Path()
            for (i in 0 until 6) {
                val angle = (60.0 * i - 30.0) * PI / 180.0
                val px = hx + hexR * cos(angle).toFloat()
                val py = hy + hexR * sin(angle).toFloat()
                if (i == 0) path.moveTo(px, py) else path.lineTo(px, py)
            }
            path.close()
            drawPath(path, color = fill)
            drawPath(path, color = stroke, style = Stroke(width = strokePx))
        }

        val strokePx = 1.8.dp.toPx()
        // Tile pointy-top axial coordinates (q, r) around (0, 0)
        for (r in -4..4) {
            for (q in -4..4) {
                val hx = cx + dx * (q + r * 0.5f)
                val hy = cy + dy * r
                if (hx < -hexR * 2f || hx > w + hexR * 2f || hy < -hexR * 2f || hy > h + hexR * 2f) {
                    continue
                }
                val hexDist = maxOf(kotlin.math.abs(q), kotlin.math.abs(r), kotlin.math.abs(q + r))
                when (hexDist) {
                    0 -> Unit // draw center last so its orange border sits cleanly on top
                    1 -> drawHex(hx, hy, ringFill, ringStroke, strokePx)
                    else -> drawHex(hx, hy, outerFill, outerStroke, strokePx)
                }
            }
        }
        // Center cell (your current area)
        drawHex(cx, cy, centerFill, centerStroke, 2.dp.toPx())

        // Dashed reach ring
        val ringRadius = (hexR * 3.1f).coerceAtMost(minOf(w, h) * 0.44f)
        drawCircle(
            color = if (onDuty) palette.text else palette.muted,
            radius = ringRadius,
            center = Offset(cx, cy),
            style = Stroke(
                width = 2.dp.toPx(),
                pathEffect = PathEffect.dashPathEffect(floatArrayOf(10f, 14f)),
            ),
        )

        // Your position dot at center
        drawCircle(color = palette.card, radius = 9.dp.toPx(), center = Offset(cx, cy))
        drawCircle(color = if (onDuty) palette.text else palette.muted, radius = 6.dp.toPx(), center = Offset(cx, cy))
    }
}

private fun formatDistanceLabel(metres: Long): String {
    return if (metres >= 1000L) {
        val km = metres / 1000.0
        if (metres % 1000L == 0L) "${metres / 1000L} km" else "%.1f km".format(km)
    } else {
        "$metres m"
    }
}
