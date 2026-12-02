package com.bitaid.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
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
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.bitaid.app.AppSnapshot
import com.bitaid.app.FiatDisplay
import com.bitaid.app.NativeBridge
import com.bitaid.app.VerifiedLocation
import kotlin.math.atan2
import kotlin.math.cos
import kotlin.math.roundToLong
import kotlin.math.sin
import kotlin.math.sqrt

/**
 * Full-screen "En route" takeover shown automatically once the responder accepts an alert and
 * the caller's sealed verified location arrives (`handoff/to-neon/2026-11-30-offline-map-feedback.md`).
 */
@Composable
internal fun EnRouteTakeoverScreen(
    snap: AppSnapshot,
    location: VerifiedLocation,
    responderPos: Pair<Double, Double>?,
    navAppLabel: String,
    navPrivacyAck: Boolean,
    onConfirmNavPrivacy: () -> Unit,
    onNavigate: (Double, Double) -> Unit,
    onReleaseSeat: (String) -> Unit,
    onSubmitVote: (String, List<String>, Boolean, Boolean) -> Unit,
    onMinimizeToStatus: () -> Unit,
) {
    var showPrivacyDialog by remember { mutableStateOf(false) }
    var showReleaseDialog by remember { mutableStateOf(false) }
    var coordDraft by remember { mutableStateOf("") }

    val distM = remember(responderPos, location.lat, location.lon) {
        responderPos?.let { haversineMeters(it.first, it.second, location.lat, location.lon).roundToLong() }
    }
    val distLabel = distM?.let { m ->
        if (m >= 1000L) "%.1f km".format(m / 1000.0) else "$m m"
    }
    val etaLabel = distM?.let { m ->
        val driveMin = ((m / 500.0).roundToLong()).coerceAtLeast(1L)
        val walkMin = ((m / 80.0).roundToLong()).coerceAtLeast(1L)
        if (m <= 1200L) "~$walkMin min walk · ~$driveMin min drive" else "~$driveMin min drive"
    }

    if (showPrivacyDialog) {
        AlertDialog(
            onDismissRequest = { showPrivacyDialog = false },
            containerColor = BitaidCard,
            titleContentColor = BitaidDark,
            textContentColor = BitaidDark,
            title = { Text("Share location with $navAppLabel?", color = BitaidDark) },
            text = {
                Text(
                    "Opening turn-by-turn navigation hands the caller's coordinates (${location.lat}, ${location.lon}) " +
                        "to $navAppLabel.\n\n" +
                        "For offline navigation without Google, install OsmAnd or Organic Maps.",
                    color = BitaidDark,
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    showPrivacyDialog = false
                    onConfirmNavPrivacy()
                    onNavigate(location.lat, location.lon)
                }) {
                    Text("Open $navAppLabel", color = BitaidOrange, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showPrivacyDialog = false }) {
                    Text("Cancel", color = BitaidMuted)
                }
            },
        )
    }

    if (showReleaseDialog) {
        AlertDialog(
            onDismissRequest = { showReleaseDialog = false },
            containerColor = BitaidCard,
            titleContentColor = BitaidDark,
            textContentColor = BitaidDark,
            title = { Text("Release your seat?", color = BitaidDark) },
            text = {
                Text(
                    "If you cannot reach the scene (breakdown, traffic, or unsafe), releasing your seat " +
                        "before your deadline frees it for a standby responder at zero bond penalty.\n\n" +
                        "Holding a seat silently without arriving forfeits your exposure bond at settlement.",
                    color = BitaidDark,
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    showReleaseDialog = false
                    onReleaseSeat(location.caseId)
                }) {
                    Text("Release seat", color = BitaidRed, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showReleaseDialog = false }) {
                    Text("Stay en route", color = BitaidMuted)
                }
            },
        )
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(BitaidBg)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 14.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // Header bar
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column {
                Text("En route", fontSize = 24.sp, fontWeight = FontWeight.Bold, color = BitaidDark)
                Text(
                    text = if (distLabel != null && etaLabel != null) {
                        "$distLabel · $etaLabel"
                    } else {
                        "Verified location · case ${location.caseId.take(8)}"
                    },
                    fontSize = 13.sp,
                    color = BitaidOrange,
                    fontWeight = FontWeight.SemiBold,
                )
            }
            OutlinedButton(
                onClick = onMinimizeToStatus,
                shape = RoundedCornerShape(99.dp),
                border = BorderStroke(1.dp, BitaidBorder),
            ) {
                Text("Status", fontSize = 12.sp, color = BitaidDark)
            }
        }

        // Offline map hero centered on caller + responder + straight connecting line
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(20.dp),
            color = BitaidCard,
            border = BorderStroke(1.dp, BitaidBorder),
        ) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(310.dp)
                    .clip(RoundedCornerShape(20.dp)),
            ) {
                val installedPath = snap.offlineMap.installedMapPath
                val inBounds = installedPath != null && mapFileContains(installedPath, location.lat, location.lon)
                if (installedPath != null && inBounds) {
                    OfflineMapsforgeEnRouteView(
                        mapFilePath = installedPath,
                        callerLat = location.lat,
                        callerLon = location.lon,
                        responderPos = responderPos,
                        distanceM = distM,
                        modifier = Modifier.fillMaxSize(),
                    )
                    Text(
                        text = "© OpenStreetMap contributors",
                        fontSize = 10.sp,
                        color = BitaidDark,
                        modifier = Modifier
                            .align(Alignment.BottomEnd)
                            .padding(6.dp)
                            .clip(RoundedCornerShape(6.dp))
                            .background(BitaidCard.copy(alpha = 0.85f))
                            .padding(horizontal = 6.dp, vertical = 2.dp),
                    )
                } else {
                    EnRouteFallbackCanvas(
                        hasResponder = responderPos != null,
                        modifier = Modifier.fillMaxSize(),
                    )
                }

                // Exact coordinates badge
                Text(
                    text = "%.5f, %.5f".format(location.lat, location.lon),
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    color = BitaidDark,
                    modifier = Modifier
                        .align(Alignment.TopStart)
                        .padding(10.dp)
                        .clip(RoundedCornerShape(8.dp))
                        .background(BitaidCard.copy(alpha = 0.90f))
                        .padding(horizontal = 8.dp, vertical = 4.dp),
                )
            }
        }

        // One large primary Navigate button
        Button(
            onClick = {
                if (navPrivacyAck) {
                    onNavigate(location.lat, location.lon)
                } else {
                    showPrivacyDialog = true
                }
            },
            modifier = Modifier
                .fillMaxWidth()
                .height(56.dp),
            shape = RoundedCornerShape(16.dp),
            colors = ButtonDefaults.buttonColors(containerColor = BitaidOrange, contentColor = Color(0xFF19191C)),
        ) {
            Text(
                text = "Navigate ($navAppLabel)",
                fontSize = 17.sp,
                fontWeight = FontWeight.Bold,
            )
        }

        // Bounty package summary (shared 4-line PaymentPacketRows matching Alert & Caller Setup)
        snap.activeOffer?.let { offer ->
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
                    Text("Payment packet", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                    PaymentPacketRows(
                        deposit = offer.deposit,
                        bounty = offer.bounty,
                        reward = offer.reward,
                        intervenerPct = offer.intervenerPct,
                        fiatQuote = snap.fiatQuote,
                    )
                }
            }
        }

        // Live caller updates (poll answers, text notes, duress)
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            color = BitaidCard,
            border = BorderStroke(1.dp, BitaidBorder),
        ) {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text("Live updates from caller", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                if (snap.callerUpdates.isEmpty()) {
                    Text("No updates yet — poll answers or messages from the caller will appear here.", fontSize = 12.sp, color = BitaidMuted)
                } else {
                    HorizontalDivider(color = BitaidBorder)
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

        // Confirmation-aware closer-standby prompt (§5.2, PR #49):
        // Pre-confirmation -> one-tap timely release to seat the closer standby unit;
        // Post-confirmation -> seats are fixed, offer UnitMember sub-hire instead.
        snap.closerStandby?.let { offer ->
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                color = BitaidCard,
                border = BorderStroke(1.5.dp, BitaidOrange),
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = if (offer.confirmed) {
                            "Closer standby unit available — add to your seat?"
                        } else {
                            "Closer unit on standby — release your seat to it?"
                        },
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = BitaidDark,
                    )
                    Text(
                        text = if (offer.confirmed) {
                            "Incident is confirmed (seats fixed). You can add ${offer.standbyPubkey.take(8)} as a UnitMember under your bond."
                        } else {
                            "Unit ${offer.standbyPubkey.take(8)} (ETA band ${offer.etaBand}) is waiting. Releasing now is free and lets the caller seat it."
                        },
                        fontSize = 12.sp,
                        color = BitaidMuted,
                    )
                    Button(
                        onClick = {
                            if (offer.confirmed) {
                                NativeBridge.sendAddUnitMember(location.caseId, offer.standbyPubkey, "standby")
                            } else {
                                onReleaseSeat("released to closer standby unit")
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = BitaidOrange, contentColor = Color.White),
                    ) {
                        Text(
                            text = if (offer.confirmed) "Add to my seat (UnitMember)" else "Release seat to closer unit",
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                }
            }
        }

        // Tactical scene channel (seated units + UnitMembers + caller ONLY; §5.2, PR #49)
        if (snap.seatStatus != "standby") {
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
                    Text("Tactical scene channel", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        listOf("hold", "clear", "contact", "challenge", "bang", "taser", "shots", "resolved").forEach { call ->
                            val isDanger = call == "hold" || call == "challenge" || call == "shots"
                            OutlinedButton(
                                onClick = { NativeBridge.sendSceneCall(location.caseId, call, "") },
                                shape = RoundedCornerShape(10.dp),
                                border = BorderStroke(1.dp, if (isDanger) BitaidRed else BitaidBorder),
                            ) {
                                Text(
                                    text = call.uppercase(),
                                    fontSize = 11.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = if (isDanger) BitaidRed else BitaidDark,
                                )
                            }
                        }
                    }
                    if (snap.unitMembers.isNotEmpty()) {
                        Text(
                            text = "Unit members: ${snap.unitMembers.joinToString(", ")}",
                            fontSize = 12.sp,
                            color = BitaidMuted,
                        )
                    }
                    if (snap.sceneMessages.isNotEmpty()) {
                        HorizontalDivider(color = BitaidBorder)
                        snap.sceneMessages.takeLast(8).forEach { msg ->
                            Text(
                                text = "• [${msg.kind.uppercase()}] ${msg.sender.take(8)}: ${msg.body}",
                                fontSize = 12.sp,
                                color = BitaidDark,
                            )
                        }
                    }
                }
            }
        }

        // Coordination room (separate coord_key, seated + standby responders; text <= 280 B; §5.2, PR #49)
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
                Text("Coordination room (seated + standby)", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                if (snap.coordMessages.isEmpty()) {
                    Text(
                        text = "Units can coordinate sub-hires or seat handoffs here (280 chars max, hashed to BCAEN).",
                        fontSize = 12.sp,
                        color = BitaidMuted,
                    )
                } else {
                    HorizontalDivider(color = BitaidBorder)
                    snap.coordMessages.takeLast(10).forEach { msg ->
                        Text(
                            text = "• ${msg.sender.take(8)}: ${msg.text}",
                            fontSize = 12.sp,
                            color = BitaidDark,
                        )
                    }
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    OutlinedTextField(
                        value = coordDraft,
                        onValueChange = { if (it.length <= 280) coordDraft = it },
                        modifier = Modifier.weight(1f),
                        singleLine = true,
                        placeholder = { Text("Message (${coordDraft.length}/280)", fontSize = 12.sp) },
                    )
                    Button(
                        onClick = {
                            val trimmed = coordDraft.trim()
                            if (trimmed.isNotEmpty()) {
                                NativeBridge.sendCoordPost(location.caseId, trimmed)
                                coordDraft = ""
                            }
                        },
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = BitaidOrange, contentColor = Color.White),
                    ) {
                        Text("Send", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }

        // Ballot prompt appears inline if voting opens while still on En route screen
        snap.ballotDue?.let { bp ->
            BallotDueCard(prompt = bp, onSubmitVote = onSubmitVote)
        }

        // Explicit opt-out button (§5.2): free release before deadline vs. silent no-show seizure
        OutlinedButton(
            onClick = { showReleaseDialog = true },
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
            border = BorderStroke(1.dp, BitaidBorder),
        ) {
            Text("Can't make it? Release seat", color = BitaidMuted, fontSize = 13.sp, fontWeight = FontWeight.Medium)
        }
    }
}

@Composable
private fun EnRouteFallbackCanvas(
    hasResponder: Boolean,
    modifier: Modifier = Modifier,
) {
    val bg = Color(0xFF1E1E22)
    val grid = Color(0xFF2E2E34)
    val lineColor = BitaidOrange
    val respColor = Color(0xFF2E7D32)
    Canvas(modifier = modifier.background(bg)) {
        val w = size.width
        val h = size.height
        val step = 36.dp.toPx()
        var x = step
        while (x < w) {
            drawLine(grid, Offset(x, 0f), Offset(x, h), strokeWidth = 1f)
            x += step
        }
        var y = step
        while (y < h) {
            drawLine(grid, Offset(0f, y), Offset(w, y), strokeWidth = 1f)
            y += step
        }
        val callerPt = if (hasResponder) Offset(w * 0.68f, h * 0.34f) else Offset(w * 0.5f, h * 0.5f)
        if (hasResponder) {
            val respPt = Offset(w * 0.30f, h * 0.68f)
            drawLine(
                color = lineColor,
                start = respPt,
                end = callerPt,
                strokeWidth = 3.dp.toPx(),
                pathEffect = PathEffect.dashPathEffect(floatArrayOf(16f, 12f)),
            )
            drawCircle(Color.White, radius = 10.dp.toPx(), center = respPt)
            drawCircle(respColor, radius = 7.dp.toPx(), center = respPt)
        }
        drawCircle(lineColor.copy(alpha = 0.25f), radius = 22.dp.toPx(), center = callerPt)
        drawCircle(Color.White, radius = 11.dp.toPx(), center = callerPt)
        drawCircle(lineColor, radius = 8.dp.toPx(), center = callerPt)
    }
}

private fun haversineMeters(lat1: Double, lon1: Double, lat2: Double, lon2: Double): Double {
    val r = 6_371_000.0
    val dLat = Math.toRadians(lat2 - lat1)
    val dLon = Math.toRadians(lon2 - lon1)
    val a = sin(dLat / 2.0) * sin(dLat / 2.0) +
        cos(Math.toRadians(lat1)) * cos(Math.toRadians(lat2)) *
        sin(dLon / 2.0) * sin(dLon / 2.0)
    return 2.0 * r * atan2(sqrt(a), sqrt((1.0 - a).coerceAtLeast(0.0)))
}

private fun satsWithApprox(sats: Long, q: com.bitaid.app.FiatQuote?): String {
    val fiat = q?.formatApprox(sats)?.text
    return if (fiat != null) "${formatSats(sats)} sats ($fiat)" else "${formatSats(sats)} sats"
}
