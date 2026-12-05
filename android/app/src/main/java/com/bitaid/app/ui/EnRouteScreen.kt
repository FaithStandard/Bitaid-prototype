package com.bitaid.app.ui

import android.graphics.BitmapFactory
import android.util.Base64
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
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
import androidx.compose.runtime.LaunchedEffect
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
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.bitaid.app.AppSnapshot
import com.bitaid.app.FiatDisplay
import com.bitaid.app.NativeBridge
import com.bitaid.app.SceneStillMsg
import com.bitaid.app.SceneVoiceMsg
import com.bitaid.app.SceneVoiceRecorder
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
    var mapExpanded by remember { mutableStateOf(false) }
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

        // Map-only top hero with overlaid distance pill, pan-lock Re-centre pill & Navigate button
        var userPanned by remember(location.caseId) { mutableStateOf(false) }
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(20.dp),
            color = BitaidCard,
            border = BorderStroke(1.dp, BitaidBorder),
        ) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(330.dp)
                    .clip(RoundedCornerShape(20.dp)),
            ) {
                val installedPaths = snap.offlineMap.installedMapPaths
                val inBounds = installedPaths.isNotEmpty() && mapFilesContain(installedPaths, location.lat, location.lon)
                if (inBounds) {
                    OfflineMapsforgeEnRouteView(
                        mapFilePaths = installedPaths,
                        callerLat = location.lat,
                        callerLon = location.lon,
                        responderPos = responderPos,
                        distanceM = distM,
                        modifier = Modifier.fillMaxSize(),
                        otherSeats = snap.seatPositions.values.map { it.lat to it.lon },
                        userPanned = userPanned,
                        onUserPan = { userPanned = true },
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

                // Compact distance + coordinates overlay pill (top-left)
                Column(
                    modifier = Modifier
                        .align(Alignment.TopStart)
                        .padding(10.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .background(BitaidCard.copy(alpha = 0.92f))
                        .padding(horizontal = 10.dp, vertical = 6.dp),
                ) {
                    if (distLabel != null && etaLabel != null) {
                        Text(
                            text = "$distLabel · $etaLabel",
                            fontSize = 13.sp,
                            fontWeight = FontWeight.Bold,
                            color = BitaidOrange,
                        )
                    }
                    Text(
                        text = "%.5f, %.5f".format(location.lat, location.lon),
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace,
                        color = BitaidDark,
                    )
                }

                // Side "Navigate" button overlaid at bottom-left on the map
                Button(
                    onClick = { onNavigate(location.lat, location.lon) },
                    modifier = Modifier
                        .align(Alignment.BottomStart)
                        .padding(10.dp),
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = BitaidOrange,
                        contentColor = BitaidAlwaysDark,
                    ),
                ) {
                    Text("Navigate", fontSize = 13.sp, fontWeight = FontWeight.Bold)
                }

                // Re-centre pill appears once the user pans the map manually
                if (userPanned) {
                    Surface(
                        modifier = Modifier
                            .align(Alignment.TopCenter)
                            .padding(top = 10.dp)
                            .clip(RoundedCornerShape(99.dp))
                            .clickable { userPanned = false },
                        shape = RoundedCornerShape(99.dp),
                        color = BitaidCard.copy(alpha = 0.94f),
                        border = BorderStroke(1.5.dp, BitaidOrange),
                    ) {
                        Text(
                            text = "Re-centre",
                            fontSize = 12.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = BitaidDark,
                            modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                        )
                    }
                }

                // Expand map to full-screen button (top-right)
                Surface(
                    modifier = Modifier
                        .align(Alignment.TopEnd)
                        .padding(10.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .clickable { mapExpanded = true },
                    shape = RoundedCornerShape(10.dp),
                    color = BitaidCard.copy(alpha = 0.92f),
                    border = BorderStroke(1.dp, BitaidBorder),
                ) {
                    Box(
                        modifier = Modifier.padding(8.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        MapExpandIcon(color = BitaidDark)
                    }
                }
            }
        }

        if (mapExpanded) {
            Dialog(
                onDismissRequest = { mapExpanded = false },
                properties = DialogProperties(usePlatformDefaultWidth = false),
            ) {
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(BitaidBg),
                ) {
                    val installedPaths = snap.offlineMap.installedMapPaths
                    val inBounds = installedPaths.isNotEmpty() && mapFilesContain(installedPaths, location.lat, location.lon)
                    if (inBounds) {
                        OfflineMapsforgeEnRouteView(
                            mapFilePaths = installedPaths,
                            callerLat = location.lat,
                            callerLon = location.lon,
                            responderPos = responderPos,
                            distanceM = distM,
                            modifier = Modifier.fillMaxSize(),
                            otherSeats = snap.seatPositions.values.map { it.lat to it.lon },
                        )
                    } else {
                        EnRouteFallbackCanvas(
                            hasResponder = responderPos != null,
                            modifier = Modifier.fillMaxSize(),
                        )
                    }
                    Surface(
                        modifier = Modifier
                            .align(Alignment.TopStart)
                            .padding(16.dp)
                            .clip(RoundedCornerShape(99.dp))
                            .clickable { mapExpanded = false },
                        shape = RoundedCornerShape(99.dp),
                        color = BitaidCard.copy(alpha = 0.94f),
                        border = BorderStroke(1.dp, BitaidBorder),
                    ) {
                        Text(
                            text = "✕ Close",
                            fontSize = 13.sp,
                            fontWeight = FontWeight.Bold,
                            color = BitaidDark,
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                        )
                    }
                    Surface(
                        modifier = Modifier
                            .align(Alignment.BottomCenter)
                            .padding(20.dp),
                        shape = RoundedCornerShape(99.dp),
                        color = BitaidCard.copy(alpha = 0.94f),
                        border = BorderStroke(1.dp, BitaidBorder),
                    ) {
                        Text(
                            text = "%.5f, %.5f".format(location.lat, location.lon),
                            fontSize = 12.sp,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.SemiBold,
                            color = BitaidDark,
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                        )
                    }
                }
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

        // Post-confirmation UnitMember sub-hire offer (§5.2, PR #49):
        // Never prompt a seated/en-route responder to release because someone closer accepted —
        // Release exists strictly for "Can't make it?". Only offer adding a closer standby unit
        // under this seat's bond once the incident is confirmed.
        snap.closerStandby?.takeIf { it.confirmed }?.let { offer ->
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
                        text = "Closer standby unit available — add to your seat?",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = BitaidDark,
                    )
                    Text(
                        text = "Incident is confirmed (seats fixed). You can add ${offer.standbyPubkey.take(8)} (ETA band ${offer.etaBand}) as a UnitMember under your bond.",
                        fontSize = 12.sp,
                        color = BitaidMuted,
                    )
                    Button(
                        onClick = {
                            NativeBridge.sendAddUnitMember(location.caseId, offer.standbyPubkey, "standby")
                        },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = BitaidOrange, contentColor = Color.White),
                    ) {
                        Text(
                            text = "Add to my seat (UnitMember)",
                            fontSize = 13.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                }
            }
        }

        // Tactical scene channel (seated units + UnitMembers + caller ONLY; §5.2, PR #49)
        if (snap.seatStatus != "standby") {
            // Manual "I'm here" on-scene claim (§11.5): sends OnScene with the current signed fix
            // even if indoor/network accuracy failed the automatic Q5 threshold.
            var claimedOnScene by remember(location.caseId) { mutableStateOf(false) }
            var confirmFarClaim by remember(location.caseId) { mutableStateOf(false) }
            LaunchedEffect(snap.onSceneRefusedNote) {
                if (snap.onSceneRefusedNote != null) {
                    claimedOnScene = false
                }
            }
            val onSceneNow = (claimedOnScene && snap.onSceneRefusedNote == null) || snap.callerOnSceneCount > 0
            val hasRealFix = com.bitaid.app.BitaidState.lastFixAtSecs > 0L &&
                com.bitaid.app.BitaidState.lastFixLat.isFinite() &&
                com.bitaid.app.BitaidState.lastFixLon.isFinite() &&
                !(com.bitaid.app.BitaidState.lastFixLat == 0.0 && com.bitaid.app.BitaidState.lastFixLon == 0.0)
            val sendClaimNow: () -> Unit = {
                val lat = com.bitaid.app.BitaidState.lastFixLat
                val lon = com.bitaid.app.BitaidState.lastFixLon
                val acc = com.bitaid.app.BitaidState.lastFixAccuracyM
                val at = com.bitaid.app.BitaidState.lastFixAtSecs
                NativeBridge.sendClaimOnScene(location.caseId, lat, lon, acc, at)
                claimedOnScene = true
            }
            if (confirmFarClaim) {
                AlertDialog(
                    onDismissRequest = { confirmFarClaim = false },
                    title = { Text("You look > 150 m away") },
                    text = {
                        Text(
                            "Your GPS reads about ${distM ?: "?"} m from the caller. " +
                                "Only claim on-scene if you are physically with the caller (e.g. indoor GPS drift).",
                        )
                    },
                    confirmButton = {
                        TextButton(onClick = {
                            confirmFarClaim = false
                            sendClaimNow()
                        }) {
                            Text("Yes, I'm here", color = BitaidOrange, fontWeight = FontWeight.Bold)
                        }
                    },
                    dismissButton = {
                        TextButton(onClick = { confirmFarClaim = false }) {
                            Text("Cancel", color = BitaidMuted)
                        }
                    },
                )
            }
            Button(
                onClick = {
                    if (distM != null && distM > 150L) {
                        confirmFarClaim = true
                    } else {
                        sendClaimNow()
                    }
                },
                enabled = !onSceneNow && hasRealFix,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(50.dp),
                shape = RoundedCornerShape(14.dp),
                colors = ButtonDefaults.buttonColors(
                    // Fixed colours: BitaidDark is the theme's TEXT colour (near-white in dark mode),
                    // so it made a white button with white text.
                    containerColor = if (onSceneNow) BitaidGreen else BitaidOrange,
                    contentColor = if (onSceneNow) Color.White else BitaidAlwaysDark,
                    disabledContainerColor = if (onSceneNow) BitaidGreen.copy(alpha = 0.85f) else BitaidBorder,
                    disabledContentColor = if (onSceneNow) Color.White else BitaidMuted,
                ),
            ) {
                Text(
                    text = when {
                        onSceneNow -> "✓ On scene (arrival anchored)"
                        !hasRealFix -> "Waiting for GPS fix to mark on scene…"
                        else -> "📍 I'm here (mark on scene)"
                    },
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                )
            }
            if (!snap.onSceneRefusedNote.isNullOrBlank() && !onSceneNow) {
                Text(
                    text = snap.onSceneRefusedNote,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium,
                    color = BitaidRed,
                )
            }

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
                    TacticalCallStrip(caseId = location.caseId)
                    if (snap.unitMembers.isNotEmpty()) {
                        Text(
                            text = "Unit members: ${snap.unitMembers.joinToString(", ")}",
                            fontSize = 12.sp,
                            color = BitaidMuted,
                        )
                    }
                    if (snap.sceneStills.isNotEmpty()) {
                        HorizontalDivider(color = BitaidBorder)
                        SceneStillStrip(stills = snap.sceneStills)
                    }
                    HorizontalDivider(color = BitaidBorder)
                    SceneVoiceBar(
                        caseId = location.caseId,
                        voices = snap.sceneVoices,
                        callbackNumber = snap.sceneCallbackNumber,
                    )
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

internal fun haversineMeters(lat1: Double, lon1: Double, lat2: Double, lon2: Double): Double {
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

/**
 * Horizontal thumbnail strip for tactical scene-channel stills (seated units + caller only).
 * Tapping any thumbnail opens a full-screen viewer with camera tag and SHA-256 prefix.
 */
@Composable
internal fun SceneStillStrip(stills: List<SceneStillMsg>) {
    var zoomedStill by remember { mutableStateOf<SceneStillMsg?>(null) }

    zoomedStill?.let { still ->
        val bmp = remember(still.sha256, still.jpegB64) {
            runCatching {
                val bytes = Base64.decode(still.jpegB64, Base64.DEFAULT)
                BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
            }.getOrNull()
        }
        Dialog(
            onDismissRequest = { zoomedStill = null },
            properties = DialogProperties(usePlatformDefaultWidth = false),
        ) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(Color.Black),
            ) {
                if (bmp != null) {
                    Image(
                        bitmap = bmp.asImageBitmap(),
                        contentDescription = "Scene still (${still.camera})",
                        contentScale = ContentScale.Fit,
                        modifier = Modifier.fillMaxSize(),
                    )
                }
                Surface(
                    modifier = Modifier
                        .align(Alignment.TopStart)
                        .padding(16.dp)
                        .clip(RoundedCornerShape(99.dp))
                        .clickable { zoomedStill = null },
                    shape = RoundedCornerShape(99.dp),
                    color = BitaidAlwaysDark.copy(alpha = 0.85f),
                ) {
                    Text(
                        text = "✕ Close",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Bold,
                        color = Color.White,
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                    )
                }
                Surface(
                    modifier = Modifier
                        .align(Alignment.BottomCenter)
                        .padding(20.dp),
                    shape = RoundedCornerShape(12.dp),
                    color = BitaidAlwaysDark.copy(alpha = 0.85f),
                ) {
                    Text(
                        text = "Scene still (${still.camera}) · sha256=${still.sha256.take(16)}",
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        color = Color.White,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                    )
                }
            }
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(
            text = "Scene photos (${stills.size}) — tap to zoom",
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold,
            color = BitaidMuted,
        )
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            stills.asReversed().forEach { still ->
                val thumb = remember(still.sha256, still.jpegB64) {
                    runCatching {
                        val bytes = Base64.decode(still.jpegB64, Base64.DEFAULT)
                        BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
                    }.getOrNull()
                }
                if (thumb != null) {
                    Surface(
                        modifier = Modifier
                            .size(84.dp)
                            .clip(RoundedCornerShape(12.dp))
                            .clickable { zoomedStill = still },
                        shape = RoundedCornerShape(12.dp),
                        border = BorderStroke(1.dp, BitaidBorder),
                    ) {
                        Image(
                            bitmap = thumb.asImageBitmap(),
                            contentDescription = "Scene photo thumbnail",
                            contentScale = ContentScale.Crop,
                            modifier = Modifier.fillMaxSize(),
                        )
                    }
                }
            }
        }
    }
}

/**
 * Tactical scene-channel voice clips (<= 15 s PTT + playable chips) and opt-in off-Tor caller
 * callback button (seated units + caller only).
 */
@Composable
internal fun SceneVoiceBar(
    caseId: String,
    voices: List<SceneVoiceMsg>,
    callbackNumber: String?,
) {
    val ctx = androidx.compose.ui.platform.LocalContext.current
    var recording by remember { mutableStateOf(false) }

    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (!callbackNumber.isNullOrBlank()) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                color = BitaidGreen.copy(alpha = 0.08f),
                border = BorderStroke(1.5.dp, BitaidGreen),
            ) {
                Column(
                    modifier = Modifier.padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text(
                        text = "Caller callback number (off-Tor, opted in)",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = BitaidDark,
                    )
                    Text(
                        text = callbackNumber.trim(),
                        fontSize = 16.sp,
                        fontWeight = FontWeight.Bold,
                        color = BitaidDark,
                    )
                    Button(
                        onClick = {
                            val intent = android.content.Intent(
                                android.content.Intent.ACTION_DIAL,
                                android.net.Uri.parse("tel:${android.net.Uri.encode(callbackNumber.trim())}"),
                            )
                            runCatching { ctx.startActivity(intent) }
                        },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(48.dp),
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = BitaidGreen, contentColor = Color.White),
                    ) {
                        Text(
                            text = "📞 Call caller",
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Bold,
                        )
                    }
                }
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Button(
                onClick = {
                    if (!recording) {
                        if (SceneVoiceRecorder.start(ctx)) {
                            recording = true
                        }
                    } else {
                        recording = false
                        SceneVoiceRecorder.stopAndSend(caseId)
                    }
                },
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (recording) BitaidRed else BitaidOrange,
                    contentColor = if (recording) Color.White else BitaidAlwaysDark,
                ),
            ) {
                Text(
                    text = if (recording) "⏹ Send voice" else "🎙 Voice (≤15s)",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                )
            }
            if (voices.isEmpty()) {
                Text("No voice clips yet", fontSize = 12.sp, color = BitaidMuted)
            }
        }

        if (voices.isNotEmpty()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                voices.asReversed().forEach { v ->
                    OutlinedButton(
                        onClick = { SceneVoiceRecorder.playBase64(ctx, v.audioB64) },
                        shape = RoundedCornerShape(99.dp),
                        border = BorderStroke(1.dp, BitaidOrange),
                    ) {
                        Text(
                            text = "▶ ${v.sender.take(6)} (${v.secs}s)",
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = BitaidDark,
                        )
                    }
                }
            }
        }
    }
}

private fun tacticalCallMeaning(call: String): String = when (call) {
    "hold" -> "HOLD = hold position, do not advance"
    "clear" -> "CLEAR = area visually clear"
    "contact" -> "CONTACT = engaging the threat"
    "challenge" -> "CHALLENGE = verbal warning issued"
    "bang" -> "BANG = flashbang or loud blast"
    "taser" -> "TASER = less-lethal deployed"
    "shots" -> "SHOTS = gunfire heard or fired"
    "resolved" -> "RESOLVED = emergency over, open incident report"
    else -> call.uppercase()
}

@OptIn(ExperimentalFoundationApi::class)
@Composable
internal fun TacticalCallStrip(caseId: String) {
    var hint by remember { mutableStateOf<String?>(null) }
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            listOf("hold", "clear", "contact", "challenge", "bang", "taser", "shots", "resolved").forEach { call ->
                val isDanger = call == "hold" || call == "challenge" || call == "shots"
                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = Color.Transparent,
                    border = BorderStroke(1.dp, if (isDanger) BitaidRed else BitaidBorder),
                    modifier = Modifier.combinedClickable(
                        onClick = {
                            hint = null
                            NativeBridge.sendSceneCall(caseId, call, "")
                        },
                        onLongClick = {
                            hint = tacticalCallMeaning(call)
                        },
                    ),
                ) {
                    Text(
                        text = call.uppercase(),
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold,
                        color = if (isDanger) BitaidRed else BitaidDark,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    )
                }
            }
        }
        Text(
            text = hint ?: "Long-press any call for its meaning.",
            fontSize = 11.sp,
            color = if (hint != null) BitaidDark else BitaidMuted,
            fontWeight = if (hint != null) FontWeight.SemiBold else FontWeight.Normal,
        )
    }
}
