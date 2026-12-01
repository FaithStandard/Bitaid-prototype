package com.bitaid.app.ui

import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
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
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.bitaid.app.AlertPrompt
import com.bitaid.app.AppSnapshot
import com.bitaid.app.NativeBridge
import com.bitaid.app.OfflineMapStore
import com.bitaid.app.ServiceStatus
import org.json.JSONObject
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.ln
import kotlin.math.roundToLong
import kotlin.math.sin
import kotlin.math.sqrt
import kotlin.math.tan

const val MIN_REACH_M = 300L
const val MAX_REACH_M = 30_000L
const val LARGE_REACH_WARN_M = 10_000L

internal data class H3CellPoly(
    val id: String,
    val isHome: Boolean,
    val isSubscribed: Boolean,
    val boundary: List<Pair<Double, Double>>,
)

private data class H3OverlayData(
    val resolution: Int,
    val subscribedCount: Int,
    val cells: List<H3CellPoly>,
)

/**
 * Responder home screen matching `design/ResponderHome.dc.html`, with:
 * - true-scale OpenStreetMap street map fetched over Tor (zero Google Maps, zero live responder counts),
 * - live-scaling reach ring + exact H3 cells from `reach_cells` (300 m to 30 km),
 * - desaturated pulsing orange while connecting, full orange only when listening (`Event::Listening`).
 */
@Composable
fun ResponderHomeBody(
    snap: AppSnapshot,
    form: AppFormState,
    mapCenter: Pair<Double, Double>?,
    onLocate: () -> Unit,
    onDownloadRegionMap: (regionId: String, regionName: String, url: String, sha256: String) -> Unit,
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
    val isConnecting = snap.status == ServiceStatus.CONNECTING ||
        snap.status == ServiceStatus.BOOTSTRAPPING_TOR
    val isListening = snap.status == ServiceStatus.ON_DUTY ||
        snap.status == ServiceStatus.ACTIVE_CASE
    val isFault = snap.status == ServiceStatus.FAULT
    val switchChecked = isConnecting || isListening

    val reachM = (form.reachM.trim().toLongOrNull() ?: 1500L).coerceIn(MIN_REACH_M, MAX_REACH_M)
    val autoMaxM = (form.maxDistanceM.trim().toLongOrNull() ?: 1000L).coerceIn(100L, reachM)

    val infiniteTransition = rememberInfiniteTransition(label = "connectingPulse")
    val pulseAlpha by infiniteTransition.animateFloat(
        initialValue = 0.28f,
        targetValue = 0.50f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 850),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "pulseAlpha",
    )

    // Area header + auto-accept pill (design/ResponderHome.dc.html)
    val areaTitle = when (snap.status) {
        ServiceStatus.ON_DUTY -> "On duty"
        ServiceStatus.ACTIVE_CASE -> "Responding"
        ServiceStatus.CONNECTING, ServiceStatus.BOOTSTRAPPING_TOR -> "Connecting…"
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

    // Duty toggle card: desaturated pulsing orange while connecting; full orange ONLY on Event::Listening
    val dutyBorderColor = when {
        isListening -> BitaidOrange
        isConnecting -> BitaidOrange.copy(alpha = pulseAlpha)
        else -> BitaidBorder
    }
    val dutyCardBg = when {
        isConnecting -> BitaidOrange.copy(alpha = pulseAlpha * 0.22f)
        else -> BitaidCard
    }
    val switchTrackColor = when {
        isListening -> BitaidOrange
        isConnecting -> BitaidOrange.copy(alpha = pulseAlpha)
        else -> BitaidMuted
    }
    val dutyTitle = when {
        isListening -> if (snap.status == ServiceStatus.ACTIVE_CASE) "Responding" else "On duty"
        isConnecting -> "Connecting…"
        isFault -> "Stopped: needs attention"
        else -> "Go on duty"
    }
    val dutySubtitle = when {
        isFault -> snap.statusDetail.ifBlank { "Check Settings and try again." }
        isConnecting -> snap.statusDetail.ifBlank { "Starting Tor and connecting to your home node…" }
        isListening -> "Listening within ${formatDistanceLabel(reachM)} even with the screen off."
        else -> "While on duty, alerts within ${formatDistanceLabel(reachM)} reach this phone even with the screen off."
    }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        color = dutyCardBg,
        border = BorderStroke(if (isListening || isConnecting) 2.dp else 1.dp, dutyBorderColor),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 18.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(dutyTitle, fontSize = 16.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                Text(dutySubtitle, fontSize = 13.sp, color = BitaidMuted)
            }
            Switch(
                checked = switchChecked,
                onCheckedChange = onToggleDuty,
                colors = SwitchDefaults.colors(checkedTrackColor = switchTrackColor),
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

    if (snap.seatStatus == "pending" || snap.seatStatus == "standby") {
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
            color = BitaidOrange.copy(alpha = 0.14f),
            border = BorderStroke(1.5.dp, BitaidOrange),
        ) {
            Text(
                text = snap.seatStatusDetail.ifBlank {
                    if (snap.seatStatus == "pending") "Seat pending: ranking at window close…" else "Standby: you'll join if a seat opens"
                },
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
                color = BitaidDark,
                modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
            )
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

    // True-scale H3 cells + reach ring canvas (zero live responder counts; offline regional OSM
    // vector extract will render underneath in the next map step — no direct tile.openstreetmap.org calls)
    val overlayData = remember(mapCenter, reachM) {
        if (mapCenter != null) {
            parseH3Overlay(NativeBridge.reachCellPolygons(mapCenter.first, mapCenter.second, reachM))
        } else {
            null
        }
    }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        color = BitaidCard,
        border = BorderStroke(1.dp, BitaidBorder),
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(bottom = 12.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(276.dp)
                    .clip(RoundedCornerShape(topStart = 20.dp, topEnd = 20.dp)),
            ) {
                val installedPath = snap.offlineMap.installedMapPath
                val inMapBounds = installedPath != null && mapCenter != null &&
                    mapFileContains(installedPath, mapCenter.first, mapCenter.second)
                if (installedPath != null && inMapBounds && mapCenter != null && overlayData != null && overlayData.cells.isNotEmpty()) {
                    OfflineMapsforgeReachView(
                        mapFilePath = installedPath,
                        centerLat = mapCenter.first,
                        centerLon = mapCenter.second,
                        reachM = reachM,
                        cells = overlayData.cells,
                        onDuty = isListening,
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
                } else if (mapCenter != null && overlayData != null && overlayData.cells.isNotEmpty()) {
                    ReachMapCanvas(
                        centerLat = mapCenter.first,
                        centerLon = mapCenter.second,
                        reachM = reachM,
                        cells = overlayData.cells,
                        onDuty = isListening,
                        modifier = Modifier
                            .fillMaxSize()
                            .clipToBounds(),
                    )
                } else {
                    ResponderReachHexFallbackCanvas(
                        onDuty = isListening,
                        modifier = Modifier
                            .fillMaxSize()
                            .clipToBounds(),
                    )
                }

                // Single-shot "Locate" pill (no continuous tracking)
                Surface(
                    modifier = Modifier
                        .align(Alignment.TopEnd)
                        .padding(10.dp)
                        .clip(RoundedCornerShape(99.dp))
                        .clickable(onClick = onLocate),
                    shape = RoundedCornerShape(99.dp),
                    color = BitaidCard.copy(alpha = 0.92f),
                    border = BorderStroke(1.dp, BitaidBorder),
                ) {
                    Text(
                        text = if (mapCenter != null) "◎ Locate" else "◎ Locate me",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = BitaidDark,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                    )
                }
            }

            // One-tap offline street map download prompt (never automatic over mobile data)
            val mapState = snap.offlineMap
            if (mapState.downloadingRegionId != null) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 6.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    val doneMb = mapState.downloadedBytes / (1024.0 * 1024.0)
                    val totalMb = mapState.totalBytes / (1024.0 * 1024.0)
                    val label = if (mapState.totalBytes > 0L) {
                        "Downloading offline map over Tor: %.1f / %.1f MB".format(doneMb, totalMb)
                    } else {
                        "Downloading offline map over Tor: %.1f MB…".format(doneMb)
                    }
                    Text(label, fontSize = 12.sp, color = BitaidMuted)
                    if (mapState.totalBytes > 0L) {
                        LinearProgressIndicator(
                            progress = { (mapState.downloadedBytes.toFloat() / mapState.totalBytes.toFloat()).coerceIn(0f, 1f) },
                            modifier = Modifier.fillMaxWidth(),
                            color = BitaidOrange,
                        )
                    } else {
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth(), color = BitaidOrange)
                    }
                }
            } else if (mapState.installedMapPath == null ||
                (mapCenter != null && !mapFileContains(mapState.installedMapPath, mapCenter.first, mapCenter.second))
            ) {
                val outsideCurrent = mapState.installedMapPath != null
                val suggested = mapCenter?.let { OfflineMapStore.regionForPosition(it.first, it.second) }
                    ?: OfflineMapStore.REGIONS.first()
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp, vertical = 4.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    if (outsideCurrent) {
                        Text(
                            text = "You're outside the ${mapState.installedRegionName ?: "installed"} map.",
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Medium,
                            color = BitaidOrange,
                        )
                    }
                    OutlinedButton(
                        onClick = {
                            onDownloadRegionMap(
                                suggested.id,
                                suggested.name,
                                suggested.defaultUrl,
                                suggested.sha256,
                            )
                        },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                        border = BorderStroke(1.dp, BitaidBorder),
                    ) {
                        Text(
                            text = "Download offline street map (${suggested.name}, ~${suggested.approxMb} MB over Tor)",
                            fontSize = 12.sp,
                            color = BitaidDark,
                            fontWeight = FontWeight.Medium,
                        )
                    }
                    if (!mapState.error.isNullOrBlank()) {
                        Text(mapState.error, fontSize = 11.sp, color = BitaidRed)
                    }
                }
            }

            // Plain-language orientation label for orange subscribed cells vs faint grey grid
            Text(
                text = "Alerts reach you from the orange cells.",
                fontSize = 12.sp,
                color = BitaidMuted,
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 2.dp),
            )

            // Live reach slider (300 m to 30 km, logarithmic scale for smooth control at both ends)
            val sliderPos = reachToSlider(reachM)
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 16.dp, vertical = 6.dp),
                verticalArrangement = Arrangement.spacedBy(2.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "Your reach: ${formatDistanceLabel(reachM)}",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = BitaidDark,
                    )
                    val cellCount = if (snap.listeningCells > 0) snap.listeningCells else (overlayData?.subscribedCount ?: 0)
                    if (cellCount > 0) {
                        Text(
                            text = "$cellCount cells",
                            fontSize = 12.sp,
                            color = BitaidMuted,
                        )
                    }
                }
                Slider(
                    value = sliderPos,
                    onValueChange = { pos -> onChangeReachM(sliderToReach(pos)) },
                    valueRange = 0f..1f,
                    colors = SliderDefaults.colors(
                        thumbColor = BitaidOrange,
                        activeTrackColor = BitaidOrange,
                        inactiveTrackColor = BitaidBorder,
                    ),
                )
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text("300 m", fontSize = 11.sp, color = BitaidMuted)
                    Text("1.5 km", fontSize = 11.sp, color = BitaidMuted)
                    Text("10 km", fontSize = 11.sp, color = BitaidMuted)
                    Text("30 km", fontSize = 11.sp, color = BitaidMuted)
                }
                if (reachM > LARGE_REACH_WARN_M) {
                    Text(
                        text = "Large reach: you may get alerts far from where you are.",
                        fontSize = 12.sp,
                        color = BitaidOrange,
                        fontWeight = FontWeight.Medium,
                        modifier = Modifier.padding(top = 4.dp),
                    )
                }
            }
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

/**
 * True-scale Web Mercator projection of the reach ring and exact H3 cell polygons from
 * `reach_cells` on a clean themed canvas (no third-party tile server calls; offline regional
 * OSM vector extracts will plug in underneath in the next map step).
 */
@Composable
private fun ReachMapCanvas(
    centerLat: Double,
    centerLon: Double,
    reachM: Long,
    cells: List<H3CellPoly>,
    onDuty: Boolean,
    modifier: Modifier = Modifier,
) {
    val palette = LocalBitaidPalette.current
    val zoom = remember(centerLat, reachM) { pickZoomForReach(centerLat, reachM) }
    val centerWorld = remember(centerLat, centerLon, zoom) { latLonToTileCoords(centerLat, centerLon, zoom) }

    Canvas(modifier = modifier.background(palette.hexOuterFill)) {
        val w = size.width
        val h = size.height
        val cx = w * 0.5f
        val cy = h * 0.5f
        val tilePx = 256.dp.toPx()

        val (cwX, cwY) = centerWorld
        fun latLonToOffset(lat: Double, lon: Double): Offset {
            val (tx, ty) = latLonToTileCoords(lat, lon, zoom)
            val px = cx + ((tx - cwX) * tilePx).toFloat()
            val py = cy + ((ty - cwY) * tilePx).toFloat()
            return Offset(px, py)
        }

        // 1a. Faint grey surrounding context grid (no fill)
        val ctxStrokePx = 1.1.dp.toPx()
        for (cell in cells) {
            if (cell.isSubscribed || cell.boundary.size < 3) continue
            val path = Path()
            cell.boundary.forEachIndexed { idx, (la, lo) ->
                val pt = latLonToOffset(la, lo)
                if (idx == 0) path.moveTo(pt.x, pt.y) else path.lineTo(pt.x, pt.y)
            }
            path.close()
            drawPath(path, color = palette.hexOuterStroke, style = Stroke(width = ctxStrokePx))
        }
        // 1b. Draw exact H3 subscribed cells from `reach_cells` (outer cells first, home cell last)
        val strokePx = 2.0.dp.toPx()
        for (cell in cells) {
            if (!cell.isSubscribed || cell.isHome || cell.boundary.size < 3) continue
            val path = Path()
            cell.boundary.forEachIndexed { idx, (la, lo) ->
                val pt = latLonToOffset(la, lo)
                if (idx == 0) path.moveTo(pt.x, pt.y) else path.lineTo(pt.x, pt.y)
            }
            path.close()
            drawPath(path, color = palette.hexRingFill)
            drawPath(path, color = palette.hexRingStroke, style = Stroke(width = strokePx))
        }
        cells.firstOrNull { it.isHome }?.let { home ->
            if (home.boundary.size >= 3) {
                val path = Path()
                home.boundary.forEachIndexed { idx, (la, lo) ->
                    val pt = latLonToOffset(la, lo)
                    if (idx == 0) path.moveTo(pt.x, pt.y) else path.lineTo(pt.x, pt.y)
                }
                path.close()
                drawPath(path, color = if (onDuty) palette.hexCenterFill else palette.subtle)
                drawPath(path, color = if (onDuty) BitaidOrange else palette.muted, style = Stroke(width = 2.2.dp.toPx()))
            }
        }

        // 2. Draw true-scale dashed reach ring (exact Web Mercator metres per pixel)
        val metresPerTile = (40_075_016.686 * cos(Math.toRadians(centerLat))) / (1 shl zoom).toDouble()
        val ringRadiusPx = ((reachM.toDouble() / metresPerTile) * tilePx).toFloat().coerceAtLeast(10f)
        drawCircle(
            color = if (onDuty) palette.text else palette.muted,
            radius = ringRadiusPx,
            center = Offset(cx, cy),
            style = Stroke(
                width = 2.2.dp.toPx(),
                pathEffect = PathEffect.dashPathEffect(floatArrayOf(12f, 12f)),
            ),
        )

        // 3. Center position dot
        drawCircle(color = palette.card, radius = 9.dp.toPx(), center = Offset(cx, cy))
        drawCircle(color = if (onDuty) BitaidOrange else palette.muted, radius = 6.dp.toPx(), center = Offset(cx, cy))
    }
}

@Composable
private fun ResponderReachHexFallbackCanvas(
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
        val strokePx = 1.8.dp.toPx()

        fun drawHex(hx: Float, hy: Float, fill: Color, stroke: Color, sw: Float) {
            val path = Path()
            for (i in 0 until 6) {
                val angle = (60.0 * i - 30.0) * PI / 180.0
                val px = hx + hexR * cos(angle).toFloat()
                val py = hy + hexR * sin(angle).toFloat()
                if (i == 0) path.moveTo(px, py) else path.lineTo(px, py)
            }
            path.close()
            drawPath(path, color = fill)
            drawPath(path, color = stroke, style = Stroke(width = sw))
        }

        for (r in -4..4) {
            for (q in -4..4) {
                val hx = cx + dx * (q + r * 0.5f)
                val hy = cy + dy * r
                if (hx < -hexR * 2f || hx > w + hexR * 2f || hy < -hexR * 2f || hy > h + hexR * 2f) continue
                val hexDist = maxOf(kotlin.math.abs(q), kotlin.math.abs(r), kotlin.math.abs(q + r))
                when (hexDist) {
                    0 -> Unit
                    1 -> drawHex(hx, hy, palette.hexRingFill, palette.hexRingStroke, strokePx)
                    else -> drawHex(hx, hy, palette.hexOuterFill, palette.hexOuterStroke, strokePx)
                }
            }
        }
        drawHex(cx, cy, if (onDuty) palette.hexCenterFill else palette.subtle, if (onDuty) BitaidOrange else palette.muted, 2.dp.toPx())
        val ringRadius = (hexR * 3.0f).coerceAtMost(minOf(w, h) * 0.42f)
        drawCircle(
            color = if (onDuty) palette.text else palette.muted,
            radius = ringRadius,
            center = Offset(cx, cy),
            style = Stroke(width = 2.dp.toPx(), pathEffect = PathEffect.dashPathEffect(floatArrayOf(10f, 14f))),
        )
        drawCircle(color = palette.card, radius = 9.dp.toPx(), center = Offset(cx, cy))
        drawCircle(color = if (onDuty) palette.text else palette.muted, radius = 6.dp.toPx(), center = Offset(cx, cy))
    }
}

internal fun pickZoomForReach(lat: Double, reachM: Long): Int {
    // Target ~100 dp radius for the reach ring inside a 276 dp tall map (1 tile = 256 dp).
    val cosLat = cos(Math.toRadians(lat)).coerceAtLeast(0.1)
    for (z in 16 downTo 9) {
        val metresPerTile = (40_075_016.686 * cosLat) / (1 shl z).toDouble()
        val radiusDp = (reachM.toDouble() / metresPerTile) * 256.0
        if (radiusDp <= 112.0) return z
    }
    return 9
}

private fun latLonToTileCoords(lat: Double, lon: Double, zoom: Int): Pair<Double, Double> {
    val n = (1 shl zoom).toDouble()
    val x = (lon + 180.0) / 360.0 * n
    val latRad = Math.toRadians(lat.coerceIn(-85.0511, 85.0511))
    val y = (1.0 - ln(tan(latRad) + 1.0 / cos(latRad)) / PI) / 2.0 * n
    return x to y
}

private fun reachToSlider(reachM: Long): Float {
    val clamped = reachM.coerceIn(MIN_REACH_M, MAX_REACH_M).toDouble()
    val lo = ln(MIN_REACH_M.toDouble())
    val hi = ln(MAX_REACH_M.toDouble())
    return ((ln(clamped) - lo) / (hi - lo)).toFloat().coerceIn(0f, 1f)
}

private fun sliderToReach(pos: Float): Long {
    val lo = ln(MIN_REACH_M.toDouble())
    val hi = ln(MAX_REACH_M.toDouble())
    val raw = kotlin.math.exp(lo + pos.coerceIn(0f, 1f) * (hi - lo))
    val step = when {
        raw < 1_000.0 -> 100.0
        raw < 5_000.0 -> 250.0
        raw < 10_000.0 -> 500.0
        else -> 1_000.0
    }
    return ((raw / step).roundToLong() * step.roundToLong()).coerceIn(MIN_REACH_M, MAX_REACH_M)
}

private fun parseH3Overlay(json: String): H3OverlayData? {
    val obj = runCatching { JSONObject(json) }.getOrNull() ?: return null
    val res = obj.optInt("resolution", 0)
    val subCount = obj.optInt("subscribed_count", 0)
    val arr = obj.optJSONArray("cells") ?: return null
    val list = ArrayList<H3CellPoly>(arr.length())
    for (i in 0 until arr.length()) {
        val c = arr.optJSONObject(i) ?: continue
        val id = c.optString("id")
        val home = c.optBoolean("home", false)
        val subscribed = c.optBoolean("subscribed", true)
        val bArr = c.optJSONArray("boundary") ?: continue
        val pts = ArrayList<Pair<Double, Double>>(bArr.length())
        for (j in 0 until bArr.length()) {
            val pair = bArr.optJSONArray(j) ?: continue
            if (pair.length() >= 2) {
                pts.add(pair.optDouble(0) to pair.optDouble(1))
            }
        }
        if (pts.size >= 3) {
            list.add(H3CellPoly(id = id, isHome = home, isSubscribed = subscribed, boundary = pts))
        }
    }
    val actualSub = if (subCount > 0) subCount else list.count { it.isSubscribed }
    return H3OverlayData(resolution = res, subscribedCount = actualSub, cells = list)
}

private fun formatDistanceLabel(metres: Long): String {
    return if (metres >= 1000L) {
        val km = metres / 1000.0
        if (metres % 1000L == 0L) "${metres / 1000L} km" else "%.1f km".format(km)
    } else {
        "$metres m"
    }
}
