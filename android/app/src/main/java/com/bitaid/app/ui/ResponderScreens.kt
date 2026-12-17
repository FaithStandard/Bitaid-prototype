package com.bitaid.app.ui

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.Bitmap
import android.graphics.Color as AndroidColor
import android.provider.Settings as AndroidSettings
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.compose.foundation.Image
import androidx.compose.ui.graphics.asImageBitmap
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import androidx.compose.animation.core.LinearEasing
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
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipPath
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.bitaid.app.AlertPrompt
import com.bitaid.app.AppSnapshot
import com.bitaid.app.NativeBridge
import com.bitaid.app.NfcFido2Helper
import com.bitaid.app.OfflineMapStore
import com.bitaid.app.ServiceStatus
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import org.json.JSONArray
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
    var reachExpanded by remember { mutableStateOf(false) }
    var mapExpanded by remember { mutableStateOf(false) }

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

    // Single compact duty control (replaces triple-repeated Go on duty text) + auto-accept pill
    val dutyBorderColor = when {
        isListening -> BitaidOrange
        isConnecting -> BitaidOrange.copy(alpha = pulseAlpha)
        isFault -> BitaidRed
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
    val dutyLabel = when {
        isListening -> if (snap.status == ServiceStatus.ACTIVE_CASE) "Responding" else "On duty"
        isConnecting -> "Connecting…"
        isFault -> "Needs attention"
        else -> "Off duty"
    }

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Surface(
            modifier = Modifier
                .weight(1f)
                .clip(RoundedCornerShape(16.dp))
                .clickable { onToggleDuty(!switchChecked) },
            shape = RoundedCornerShape(16.dp),
            color = dutyCardBg,
            border = BorderStroke(if (isListening || isConnecting) 2.dp else 1.dp, dutyBorderColor),
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    DutyPowerIcon(
                        active = isListening,
                        connecting = isConnecting,
                        fault = isFault,
                    )
                    Text(
                        text = dutyLabel,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Bold,
                        color = BitaidDark,
                    )
                }
                Switch(
                    checked = switchChecked,
                    onCheckedChange = onToggleDuty,
                    colors = SwitchDefaults.colors(checkedTrackColor = switchTrackColor),
                )
            }
        }

        Surface(
            modifier = Modifier
                .clip(RoundedCornerShape(16.dp))
                .clickable { onOpenAutoSettings() },
            shape = RoundedCornerShape(16.dp),
            color = BitaidDark,
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 14.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                val has2fa = form.twofaPubkeyHex.trim().isNotBlank()
                val effectiveAutoOn = !has2fa && (snap.nodeAutoAcceptEnabled ?: (form.autoAccept && autoMaxM > 0L))
                val effectiveAutoM = if (snap.nodeAutoAcceptEnabled != null) snap.nodeAutoAcceptMaxM else autoMaxM
                Box(
                    modifier = Modifier
                        .size(8.dp)
                        .clip(CircleShape)
                        .background(if (effectiveAutoOn) BitaidOrange else BitaidMuted),
                )
                Text(
                    text = if (has2fa) "2FA tap" else if (effectiveAutoOn) "Auto ${formatDistanceLabel(effectiveAutoM)}" else "Auto: off",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = BitaidBg,
                )
            }
        }
    }

    if (isFault && snap.statusDetail.isNotBlank()) {
        Text(snap.statusDetail, fontSize = 12.sp, color = BitaidRed)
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
                    if (snap.seatStatus == "pending") "Head out now. Seat and payment eligibility pending." else "Standby: you'll join if a seat opens"
                },
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
                color = BitaidDark,
                modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
            )
        }
    }

    snap.bondNeedsFunding?.let { b ->
        val ctx = LocalContext.current
        val qrBitmap = remember(b.address, b.sats) {
            runCatching {
                // BIP21 needs a dot decimal whatever the phone's language
                val uri = "bitcoin:${b.address}?amount=${java.math.BigDecimal.valueOf(b.sats, 8).toPlainString()}"
                val matrix = QRCodeWriter().encode(uri, BarcodeFormat.QR_CODE, 220, 220)
                Bitmap.createBitmap(matrix.width, matrix.height, Bitmap.Config.RGB_565).apply {
                    for (x in 0 until matrix.width) {
                        for (y in 0 until matrix.height) {
                            setPixel(x, y, if (matrix.get(x, y)) AndroidColor.BLACK else AndroidColor.WHITE)
                        }
                    }
                }
            }.getOrNull()
        }
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            color = BitaidCard,
            border = BorderStroke(1.5.dp, BitaidOrange),
        ) {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Text(
                    text = "Fund Your Taproot Bond",
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                    color = BitaidDark,
                    modifier = Modifier.fillMaxWidth(),
                )
                Text(
                    text = "${"%,d".format(b.sats)} sats · fallback block #${b.fallbackHeight}",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = BitaidOrange,
                    modifier = Modifier.fillMaxWidth(),
                )
                qrBitmap?.let { bmp ->
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = Color.White,
                    ) {
                        Image(
                            bitmap = bmp.asImageBitmap(),
                            contentDescription = "Taproot bond address QR",
                            modifier = Modifier.size(180.dp).padding(8.dp),
                        )
                    }
                }
                Text(
                    text = b.address,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    color = BitaidDark,
                    modifier = Modifier.fillMaxWidth(),
                )
                Button(
                    onClick = {
                        val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                        cm?.setPrimaryClip(ClipData.newPlainText("Bitaid Bond Address", b.address))
                        Toast.makeText(ctx, "Bond address copied", Toast.LENGTH_SHORT).show()
                    },
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = BitaidOrange,
                        contentColor = Color(0xFF19191C),
                    ),
                ) {
                    Text("Copy Bond Address", fontSize = 13.sp, fontWeight = FontWeight.Bold)
                }
                Text(
                    text = "Send from your own wallet (Sparrow / hardware wallet). Duty starts automatically once confirmed.",
                    fontSize = 11.sp,
                    color = BitaidMuted,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }
    }

    // Active emergency cards stay above the reach map so they never sit below the fold
    snap.pendingTwoFa?.let { tf ->
        val ctx = LocalContext.current
        var sigIn by remember(tf.digestHex) { mutableStateOf("") }
        var nfcErr by remember(tf.digestHex) { mutableStateOf("") }
        val isFido = tf.scheme == "fido2-es256" || tf.scheme == "fido2-eddsa"
        val isBtcMsg = tf.scheme == "btc-message"
        val isSignerPhone = tf.scheme == "bip340"

        if (isFido) {
            val act = ctx as? Activity
            DisposableEffect(tf.digestHex, tf.rpId, tf.credentialId) {
                if (act != null) {
                    NfcFido2Helper.startReaderMode(
                        activity = act,
                        onTag = { iso ->
                            val res = NfcFido2Helper.getAssertion(iso, tf.rpId, tf.digestHex, tf.credentialId)
                            act.runOnUiThread {
                                when (res) {
                                    is NfcFido2Helper.NfcResult.Assertion -> {
                                        NativeBridge.sendTwoFaSignature(tf.caseId, tf.kind, res.json)
                                    }
                                    is NfcFido2Helper.NfcResult.Error -> nfcErr = res.message
                                    else -> {}
                                }
                            }
                        },
                        onError = { err -> act.runOnUiThread { nfcErr = err } },
                    )
                }
                onDispose { if (act != null) NfcFido2Helper.stopReaderMode(act) }
            }
        }

        val qrFrames = remember(tf.signerRequestJson, tf.scheme) {
            if (isSignerPhone && tf.signerRequestJson.isNotBlank()) {
                val arr = runCatching { JSONArray(NativeBridge.signerEncodeRequestQr(tf.signerRequestJson, 360)) }.getOrNull()
                List(arr?.length() ?: 0) { i -> arr!!.optString(i) }.filter { it.isNotBlank() }
            } else {
                emptyList()
            }
        }
        val respScanner = rememberLauncherForActivityResult(ScanContract()) { result ->
            val raw = result.contents?.trim().orEmpty()
            if (raw.isEmpty()) return@rememberLauncherForActivityResult
            if (raw.startsWith("B2FA1:")) {
                val decoded = JSONObject(NativeBridge.signerDecodeResponseQr(JSONArray(listOf(raw)).toString()))
                if (decoded.optBoolean("ok", false)) {
                    val sigHex = decoded.optJSONObject("response")?.optString("sig_hex").orEmpty()
                    if (sigHex.length == 128) {
                        NativeBridge.sendTwoFaSignature(tf.caseId, tf.kind, sigHex)
                    }
                } else {
                    nfcErr = decoded.optString("error", "Invalid response QR")
                }
            } else {
                val hex = runCatching { JSONObject(raw).optString("sig_hex") }.getOrDefault(raw)
                if (hex.length == 128) {
                    NativeBridge.sendTwoFaSignature(tf.caseId, tf.kind, hex)
                } else {
                    sigIn = raw
                }
            }
        }

        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            color = BitaidCard,
            border = BorderStroke(2.dp, BitaidOrange),
        ) {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    text = if (isFido) "Tap Security Key" else "2FA Approval Required (${tf.scheme})",
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Bold,
                    color = BitaidOrange,
                )
                Text(
                    text = if (isFido) "Tap your security key to accept case ${tf.caseId.take(8)}" else tf.displayText,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    fontFamily = FontFamily.Monospace,
                    color = BitaidDark,
                )
                if (isFido) {
                    Text(
                        "NFC active: hold your YubiKey against the back of the phone. Note: a YubiKey has no screen, so the tap proves you approved an action right now, not which case.",
                        fontSize = 11.sp,
                        color = BitaidMuted,
                    )
                }
                if (nfcErr.isNotBlank()) {
                    Text(nfcErr, fontSize = 11.sp, color = BitaidRed)
                }
                if (qrFrames.isNotEmpty()) {
                    SignerAnimatedQrBox(
                        title = "Scan with Offline 2FA Signer Phone",
                        frames = qrFrames,
                        copyText = tf.signerRequestJson,
                    )
                    Button(
                        onClick = {
                            val opts = ScanOptions().apply {
                                setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                                setPrompt("Scan signed response QR from your offline 2FA Signer phone")
                                setBeepEnabled(false)
                            }
                            respScanner.launch(opts)
                        },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = BitaidOrange, contentColor = Color(0xFF19191C)),
                    ) {
                        Text("Scan Signed Response QR", fontSize = 13.sp, fontWeight = FontWeight.Bold)
                    }
                }
                Text(
                    "Digest: ${tf.digestHex}",
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    color = BitaidMuted,
                )
                OutlinedButton(
                    onClick = {
                        val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        val clip = if (isBtcMsg) tf.displayText else if (isSignerPhone && tf.signerRequestJson.isNotBlank()) tf.signerRequestJson else tf.digestHex
                        cm.setPrimaryClip(ClipData.newPlainText("Bitaid 2FA", clip))
                        Toast.makeText(ctx, if (isBtcMsg) "Message copied for HWW" else "2FA challenge copied", Toast.LENGTH_SHORT).show()
                    },
                    shape = RoundedCornerShape(10.dp),
                ) {
                    Text(
                        if (isBtcMsg) "Copy Sign Message for Hardware Wallet"
                        else if (isFido) "Copy Digest for USB Security Key"
                        else "Copy Signer Request JSON / USB",
                        fontSize = 12.sp,
                    )
                }
                OutlinedTextField(
                    value = sigIn,
                    onValueChange = { sigIn = it.trim() },
                    label = {
                        Text(
                            when {
                                isFido -> "FIDO2 assertion JSON (or tap NFC above)"
                                isBtcMsg -> "BIP-137 base64 signature from HWW"
                                else -> "128-hex BIP-340 sig (or response JSON)"
                            },
                        )
                    },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                    OutlinedButton(
                        onClick = {
                            NativeBridge.sendDecline(tf.caseId)
                            com.bitaid.app.BitaidState.update { it.copy(pendingTwoFa = null) }
                        },
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp),
                    ) {
                        Text("Cancel", fontSize = 13.sp)
                    }
                    Button(
                        onClick = {
                            val trimmed = sigIn.trim()
                            val normalized = if (isSignerPhone && trimmed.startsWith("{")) {
                                runCatching { JSONObject(trimmed).optString("sig_hex") }.getOrDefault(trimmed)
                            } else {
                                trimmed
                            }
                            if (normalized.isNotEmpty()) {
                                NativeBridge.sendTwoFaSignature(tf.caseId, tf.kind, normalized)
                            } else {
                                Toast.makeText(ctx, "Provide valid 2FA signature or assertion first", Toast.LENGTH_SHORT).show()
                            }
                        },
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(10.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = BitaidOrange, contentColor = Color(0xFF19191C)),
                    ) {
                        Text("Submit 2FA", fontSize = 13.sp, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }
    }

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
                    .height(440.dp)
                    .clip(RoundedCornerShape(20.dp)),
            ) {
                val installedPaths = snap.offlineMap.installedMapPaths
                val inMapBounds = installedPaths.isNotEmpty() && mapCenter != null &&
                    mapFilesContain(installedPaths, mapCenter.first, mapCenter.second)
                if (inMapBounds && mapCenter != null && overlayData != null && overlayData.cells.isNotEmpty()) {
                    OfflineMapsforgeReachView(
                        mapFilePaths = installedPaths,
                        centerLat = mapCenter.first,
                        centerLon = mapCenter.second,
                        reachM = reachM,
                        cells = overlayData.cells,
                        onDuty = isListening,
                        modifier = Modifier.fillMaxSize(),
                        sweeping = isListening && snap.homeNodeLive,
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

                // On-duty radar sweep: Compose overlay clipped strictly to the white dashed reach
                // circle, active only while ON_DUTY + connected + Home visible (zero screen-off cost).
                // The offline map draws its own sweep anchored to the position (pans/zooms with it);
                // this overlay is only for the fallback canvases without a map.
                if (isListening && snap.homeNodeLive && !(inMapBounds && mapCenter != null && overlayData != null && overlayData.cells.isNotEmpty())) {
                    ReachRadarSweepOverlay(
                        centerLat = mapCenter?.first ?: 42.6,
                        reachM = reachM,
                        modifier = Modifier.fillMaxSize(),
                    )
                }

                // Expand map to full-screen button (top-left)
                Surface(
                    modifier = Modifier
                        .align(Alignment.TopStart)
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

                // In-map Reach bottom sheet (collapsed by default; slides up over at most half the map)
                val sliderPos = reachToSlider(reachM)
                val cellCount = if (snap.listeningCells > 0) snap.listeningCells else (overlayData?.subscribedCount ?: 0)
                if (!reachExpanded) {
                    Surface(
                        modifier = Modifier
                            .align(Alignment.BottomCenter)
                            .padding(bottom = 12.dp)
                            .clip(RoundedCornerShape(99.dp))
                            .clickable { reachExpanded = true },
                        shape = RoundedCornerShape(99.dp),
                        color = BitaidCard.copy(alpha = 0.94f),
                        border = BorderStroke(1.dp, BitaidBorder),
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Text(
                                text = if (cellCount > 0) {
                                    "Reach: ${formatDistanceLabel(reachM)} · $cellCount cells"
                                } else {
                                    "Reach: ${formatDistanceLabel(reachM)}"
                                },
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = BitaidDark,
                            )
                            Text("▴", fontSize = 13.sp, fontWeight = FontWeight.Bold, color = BitaidOrange)
                        }
                    }
                } else {
                    Surface(
                        modifier = Modifier
                            .align(Alignment.BottomCenter)
                            .fillMaxWidth()
                            .heightIn(max = 216.dp),
                        shape = RoundedCornerShape(topStart = 18.dp, topEnd = 18.dp, bottomStart = 20.dp, bottomEnd = 20.dp),
                        color = BitaidCard.copy(alpha = 0.96f),
                        border = BorderStroke(1.dp, BitaidBorder),
                    ) {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = 14.dp, vertical = 10.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(8.dp))
                                    .clickable { reachExpanded = false },
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = if (cellCount > 0) {
                                        "Reach: ${formatDistanceLabel(reachM)} · $cellCount cells"
                                    } else {
                                        "Reach: ${formatDistanceLabel(reachM)}"
                                    },
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = BitaidDark,
                                )
                                Text("▾", fontSize = 14.sp, fontWeight = FontWeight.Bold, color = BitaidOrange)
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                listOf(500L to "500 m", 1500L to "1.5 km", 5000L to "5 km", 15000L to "15 km").forEach { (presetM, label) ->
                                    val sel = reachM == presetM
                                    OutlinedButton(
                                        onClick = {
                                            onChangeReachM(presetM)
                                            reachExpanded = false
                                        },
                                        modifier = Modifier.weight(1f),
                                        shape = RoundedCornerShape(10.dp),
                                        border = BorderStroke(1.2.dp, if (sel) BitaidOrange else BitaidBorder),
                                        colors = ButtonDefaults.outlinedButtonColors(
                                            containerColor = if (sel) BitaidOrange.copy(alpha = 0.14f) else Color.Transparent,
                                        ),
                                        contentPadding = androidx.compose.foundation.layout.PaddingValues(horizontal = 4.dp, vertical = 4.dp),
                                    ) {
                                        Text(
                                            text = label,
                                            fontSize = 11.sp,
                                            fontWeight = if (sel) FontWeight.Bold else FontWeight.Medium,
                                            color = BitaidDark,
                                            maxLines = 1,
                                        )
                                    }
                                }
                            }
                            Slider(
                                value = sliderPos,
                                onValueChange = { pos -> onChangeReachM(sliderToReach(pos)) },
                                onValueChangeFinished = { reachExpanded = false },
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
                                Text("300 m", fontSize = 10.sp, color = BitaidMuted)
                                Text("1.5 km", fontSize = 10.sp, color = BitaidMuted)
                                Text("10 km", fontSize = 10.sp, color = BitaidMuted)
                                Text("30 km", fontSize = 10.sp, color = BitaidMuted)
                            }
                            if (reachM > LARGE_REACH_WARN_M) {
                                Text(
                                    text = "Large reach: you may get alerts far from where you are.",
                                    fontSize = 11.sp,
                                    color = BitaidOrange,
                                    fontWeight = FontWeight.Medium,
                                )
                            }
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
                        val inMapBounds = installedPaths.isNotEmpty() && mapCenter != null &&
                            mapFilesContain(installedPaths, mapCenter.first, mapCenter.second)
                        if (inMapBounds && mapCenter != null && overlayData != null && overlayData.cells.isNotEmpty()) {
                            OfflineMapsforgeReachView(
                                mapFilePaths = installedPaths,
                                centerLat = mapCenter.first,
                                centerLon = mapCenter.second,
                                reachM = reachM,
                                cells = overlayData.cells,
                                onDuty = isListening,
                                modifier = Modifier.fillMaxSize(),
                                sweeping = isListening && snap.homeNodeLive,
                            )
                        } else if (mapCenter != null && overlayData != null && overlayData.cells.isNotEmpty()) {
                            ReachMapCanvas(
                                centerLat = mapCenter.first,
                                centerLon = mapCenter.second,
                                reachM = reachM,
                                cells = overlayData.cells,
                                onDuty = isListening,
                                modifier = Modifier.fillMaxSize(),
                            )
                        } else {
                            ResponderReachHexFallbackCanvas(
                                onDuty = isListening,
                                modifier = Modifier.fillMaxSize(),
                            )
                        }

                        // Top-left Close button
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

                        // Top-right Locate button
                        Surface(
                            modifier = Modifier
                                .align(Alignment.TopEnd)
                                .padding(16.dp)
                                .clip(RoundedCornerShape(99.dp))
                                .clickable(onClick = onLocate),
                            shape = RoundedCornerShape(99.dp),
                            color = BitaidCard.copy(alpha = 0.94f),
                            border = BorderStroke(1.dp, BitaidBorder),
                        ) {
                            Text(
                                text = "◎ Locate",
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = BitaidDark,
                                modifier = Modifier.padding(horizontal = 14.dp, vertical = 8.dp),
                            )
                        }

                        // Bottom reach info pill
                        Surface(
                            modifier = Modifier
                                .align(Alignment.BottomCenter)
                                .padding(20.dp),
                            shape = RoundedCornerShape(99.dp),
                            color = BitaidCard.copy(alpha = 0.94f),
                            border = BorderStroke(1.dp, BitaidBorder),
                        ) {
                            val cellCount = if (snap.listeningCells > 0) snap.listeningCells else (overlayData?.subscribedCount ?: 0)
                            Text(
                                text = if (cellCount > 0) {
                                    "Reach: ${formatDistanceLabel(reachM)} · $cellCount cells"
                                } else {
                                    "Reach: ${formatDistanceLabel(reachM)}"
                                },
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = BitaidDark,
                                modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp),
                            )
                        }
                    }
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
            } else {
                val installedPaths = mapState.installedMapPaths
                val installedIds = mapState.installedMaps.mapTo(HashSet()) { it.id }
                val outsideCurrent = installedPaths.isNotEmpty() &&
                    mapCenter != null && !mapFilesContain(installedPaths, mapCenter.first, mapCenter.second)
                val needsMap = installedPaths.isEmpty() || outsideCurrent
                val matchingRegions = mapCenter?.let { OfflineMapStore.regionsForPosition(it.first, it.second) }
                    .orEmpty()
                val missingMatching = matchingRegions.filterNot { it.id in installedIds }
                if (needsMap) {
                    val suggestions = missingMatching.ifEmpty { listOf(OfflineMapStore.REGIONS.first()) }.take(3)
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
                        } else if (suggestions.size > 1) {
                            Text(
                                text = "Near a regional border — pick one or download both for full coverage:",
                                fontSize = 11.sp,
                                color = BitaidMuted,
                            )
                        }
                        suggestions.forEach { reg ->
                            OutlinedButton(
                                onClick = {
                                    onDownloadRegionMap(
                                        reg.id,
                                        reg.name,
                                        reg.defaultUrl,
                                        reg.sha256,
                                    )
                                },
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(12.dp),
                                border = BorderStroke(1.dp, BitaidBorder),
                            ) {
                                Text(
                                    text = "Download ${reg.name} (~${reg.approxMb} MB over Tor)",
                                    fontSize = 12.sp,
                                    color = BitaidDark,
                                    fontWeight = FontWeight.Medium,
                                )
                            }
                        }
                        if (!mapState.error.isNullOrBlank()) {
                            Text(mapState.error, fontSize = 11.sp, color = BitaidRed)
                        }
                    }
                } else if (mapState.installedMaps.size < 2 && missingMatching.isNotEmpty()) {
                    val borderReg = missingMatching.first()
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 16.dp, vertical = 2.dp),
                        verticalArrangement = Arrangement.spacedBy(2.dp),
                    ) {
                        OutlinedButton(
                            onClick = {
                                onDownloadRegionMap(
                                    borderReg.id,
                                    borderReg.name,
                                    borderReg.defaultUrl,
                                    borderReg.sha256,
                                )
                            },
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(12.dp),
                            border = BorderStroke(1.dp, BitaidBorder),
                        ) {
                            Text(
                                text = "Near border: + Add ${borderReg.name} (~${borderReg.approxMb} MB)",
                                fontSize = 11.sp,
                                color = BitaidMuted,
                                fontWeight = FontWeight.Medium,
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun DutyPowerIcon(
    active: Boolean,
    connecting: Boolean,
    fault: Boolean,
) {
    val bg = when {
        active -> BitaidStatusGreen
        connecting -> BitaidOrange
        fault -> BitaidRed
        else -> BitaidSubtleFill
    }
    val fg = if (active || connecting || fault) Color.White else BitaidMuted
    Box(
        modifier = Modifier
            .size(34.dp)
            .clip(CircleShape)
            .background(bg),
        contentAlignment = Alignment.Center,
    ) {
        Canvas(modifier = Modifier.size(18.dp)) {
            val sw = 2.3.dp.toPx()
            val arcInset = 2.dp.toPx()
            drawArc(
                color = fg,
                startAngle = -55f,
                sweepAngle = 290f,
                useCenter = false,
                topLeft = Offset(arcInset, arcInset),
                size = androidx.compose.ui.geometry.Size(size.width - arcInset * 2f, size.height - arcInset * 2f),
                style = Stroke(width = sw, cap = StrokeCap.Round),
            )
            drawLine(
                color = fg,
                start = Offset(size.width * 0.5f, 1.dp.toPx()),
                end = Offset(size.width * 0.5f, size.height * 0.48f),
                strokeWidth = sw,
                cap = StrokeCap.Round,
            )
        }
    }
}

@Composable
internal fun MapExpandIcon(color: Color, modifier: Modifier = Modifier) {
    Canvas(modifier = modifier.size(16.dp)) {
        val sw = 1.9.dp.toPx()
        val w = size.width
        val h = size.height
        val leg = w * 0.32f
        // Top-left corner
        drawLine(color, Offset(0f, 0f), Offset(leg, 0f), strokeWidth = sw, cap = StrokeCap.Round)
        drawLine(color, Offset(0f, 0f), Offset(0f, leg), strokeWidth = sw, cap = StrokeCap.Round)
        // Top-right corner
        drawLine(color, Offset(w, 0f), Offset(w - leg, 0f), strokeWidth = sw, cap = StrokeCap.Round)
        drawLine(color, Offset(w, 0f), Offset(w, leg), strokeWidth = sw, cap = StrokeCap.Round)
        // Bottom-left corner
        drawLine(color, Offset(0f, h), Offset(leg, h), strokeWidth = sw, cap = StrokeCap.Round)
        drawLine(color, Offset(0f, h), Offset(0f, h - leg), strokeWidth = sw, cap = StrokeCap.Round)
        // Bottom-right corner
        drawLine(color, Offset(w, h), Offset(w - leg, h), strokeWidth = sw, cap = StrokeCap.Round)
        drawLine(color, Offset(w, h), Offset(w, h - leg), strokeWidth = sw, cap = StrokeCap.Round)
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

/**
 * On-duty radar sweep overlay (Batch I): draws a bright 2 dp "Connected" green scan line sweeping
 * top → bottom strictly inside the responder's dashed reach circle over 4 s (+ 1 s pause), with
 * a 35 % → 0 % trailing halo above the line (25 % of circle height) and nothing below it.
 * When system animations are off, renders a faint static green edge glow instead.
 */
@Composable
private fun ReachRadarSweepOverlay(
    centerLat: Double,
    reachM: Long,
    modifier: Modifier = Modifier,
) {
    val ctx = LocalContext.current
    val animationsOff = remember(ctx) {
        runCatching {
            AndroidSettings.Global.getFloat(
                ctx.contentResolver,
                AndroidSettings.Global.ANIMATOR_DURATION_SCALE,
                1f,
            ) == 0f
        }.getOrDefault(false)
    }
    val zoom = remember(centerLat, reachM) { pickZoomForReach(centerLat, reachM) }
    val cosLat = cos(Math.toRadians(centerLat)).coerceAtLeast(0.1)
    val metresPerTile = (40_075_016.686 * cosLat) / (1 shl zoom).toDouble()
    val reachRadiusDp = ((reachM.toDouble() / metresPerTile) * 256.0).toFloat()

    if (animationsOff) {
        Canvas(modifier = modifier) {
            val cx = size.width / 2f
            val cy = size.height / 2f
            val r = reachRadiusDp.dp.toPx().coerceIn(48.dp.toPx(), minOf(size.width, size.height) * 0.48f)
            drawCircle(
                color = BitaidStatusGreen.copy(alpha = 0.22f),
                radius = r,
                center = Offset(cx, cy),
                style = Stroke(width = 4.dp.toPx()),
            )
        }
        return
    }

    val infinite = rememberInfiniteTransition(label = "radar_sweep")
    // 0.0..0.8 = 4 s active sweep top → bottom; 0.8..1.0 = 1 s pause before repeating.
    val phase by infinite.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 5_000, easing = LinearEasing),
            repeatMode = RepeatMode.Restart,
        ),
        label = "radar_phase",
    )

    Canvas(modifier = modifier) {
        val cx = size.width / 2f
        val cy = size.height / 2f
        val r = reachRadiusDp.dp.toPx().coerceIn(48.dp.toPx(), minOf(size.width, size.height) * 0.48f)
        if (phase > 0.8f) return@Canvas
        val t = (phase / 0.8f).coerceIn(0f, 1f)
        val topY = cy - r
        val diameter = r * 2f
        val scanY = topY + diameter * t
        val haloH = diameter * 0.25f
        val haloTop = scanY - haloH

        val circlePath = Path().apply {
            addOval(Rect(cx - r, cy - r, cx + r, cy + r))
        }
        clipPath(circlePath) {
            // Trailing halo strictly above the scan line (0 % at top -> 35 % at line)
            drawRect(
                brush = Brush.verticalGradient(
                    colors = listOf(Color.Transparent, BitaidStatusGreen.copy(alpha = 0.35f)),
                    startY = haloTop,
                    endY = scanY,
                ),
                topLeft = Offset(cx - r, haloTop),
                size = Size(diameter, haloH),
            )
            // Bright 2 dp scan line
            drawLine(
                color = BitaidStatusGreen,
                start = Offset(cx - r, scanY),
                end = Offset(cx + r, scanY),
                strokeWidth = 2.dp.toPx(),
            )
        }
    }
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
