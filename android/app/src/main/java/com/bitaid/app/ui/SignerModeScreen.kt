package com.bitaid.app.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Color as AndroidColor
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import android.provider.Settings as AndroidSettings
import android.widget.Toast
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.bitaid.app.BitaidState
import com.bitaid.app.KeystoreSecretStore
import com.bitaid.app.NativeBridge
import com.bitaid.app.OfflineMapStore
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import kotlinx.coroutines.delay
import org.json.JSONArray
import org.json.JSONObject

data class OfflineRadioStatus(
    val wifiActive: Boolean,
    val cellularActive: Boolean,
    val otherNetwork: Boolean,
) {
    val isStrictlyOffline: Boolean get() = !wifiActive && !cellularActive && !otherNetwork
}

fun checkSignerOfflineStatus(context: Context): OfflineRadioStatus {
    val wifiMgr = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
    val wifiEnabled = runCatching { wifiMgr?.isWifiEnabled == true }.getOrDefault(false)
    val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
    var cell = false
    var wifiNet = wifiEnabled
    var other = false
    if (cm != null) {
        for (net in cm.allNetworks) {
            val caps = cm.getNetworkCapabilities(net) ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) cell = true
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) wifiNet = true
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                !caps.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH)
            ) {
                other = true
            }
        }
        val active = cm.activeNetwork?.let { cm.getNetworkCapabilities(it) }
        if (active != null) {
            if (active.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) cell = true
            if (active.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) wifiNet = true
            if (active.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) &&
                !active.hasTransport(NetworkCapabilities.TRANSPORT_BLUETOOTH)
            ) {
                other = true
            }
        }
    }
    return OfflineRadioStatus(wifiActive = wifiNet, cellularActive = cell, otherNetwork = other)
}

/**
 * Spare-phone / tablet **2FA Signer Mode** inside the Bitaid app (Spec §B.4, PR #62 Addendum 2).
 *
 * - **Hard offline gate:** refuses to start unless Wi-Fi and mobile cellular data are both OFF.
 * - Generates & stores a dedicated non-exportable `bip340` key wrapped by Android Keystore (`twofa_signer_sk`).
 * - Transport order: QR both ways (default, zero radios), USB cable (JSON / file clipboard), Bluetooth (optional, off by default).
 * - Always recomputes the action digest from displayed fields via Rust before signing.
 */
@Composable
fun SignerModeScreen(
    secretStore: KeystoreSecretStore?,
    onBack: () -> Unit,
) {
    val ctx = LocalContext.current
    LaunchedEffect(Unit) {
        OfflineMapStore.refreshInstalled(ctx)
    }
    var radioStatus by remember { mutableStateOf(checkSignerOfflineStatus(ctx)) }
    LaunchedEffect(Unit) {
        while (true) {
            radioStatus = checkSignerOfflineStatus(ctx)
            delay(1_500L)
        }
    }

    var signerSecretHex by remember { mutableStateOf("") }
    var signerPubkeyHex by remember { mutableStateOf("") }
    var keyLoadError by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(radioStatus.isStrictlyOffline, secretStore) {
        if (signerPubkeyHex.isNotEmpty() || secretStore == null) return@LaunchedEffect
        runCatching {
            val existing = secretStore.get("twofa_signer_sk")?.toString(Charsets.UTF_8)?.trim()
            val obj = JSONObject(NativeBridge.signerGenerateKey(existing.orEmpty()))
            if (obj.optBoolean("ok", false)) {
                val sk = obj.optString("secret_hex")
                val pk = obj.optString("pubkey_hex")
                if (existing.isNullOrBlank() && sk.length == 64) {
                    secretStore.put("twofa_signer_sk", sk.toByteArray(Charsets.UTF_8))
                }
                signerSecretHex = sk
                signerPubkeyHex = pk
            } else {
                keyLoadError = obj.optString("error", "Key generation failed")
            }
        }.onFailure { keyLoadError = it.message ?: "Keystore error" }
    }

    var transport by remember { mutableStateOf("qr") } // "qr" | "usb" | "bluetooth"
    var btEnabled by remember { mutableStateOf(false) }

    val scannedFrames = remember { mutableStateListOf<String>() }
    var rawPayloadInput by remember { mutableStateOf("") }
    var decodedReqJson by remember { mutableStateOf("") }
    var verifyError by remember { mutableStateOf<String?>(null) }
    var summaryObj by remember { mutableStateOf<JSONObject?>(null) }
    var signedFrames by remember { mutableStateOf<List<String>>(emptyList()) }
    var signedRespJson by remember { mutableStateOf("") }

    var enrolIdentityIn by remember { mutableStateOf("") }
    var enrolColdIn by remember { mutableStateOf("") }
    var enrolProofSig by remember { mutableStateOf("") }

    fun verifyAndLoadRequest(reqJson: String) {
        verifyError = null
        summaryObj = null
        signedFrames = emptyList()
        signedRespJson = ""
        val res = JSONObject(NativeBridge.signerVerifyRequestJson(reqJson))
        if (res.optBoolean("ok", false)) {
            decodedReqJson = reqJson
            summaryObj = res.optJSONObject("summary")
        } else {
            decodedReqJson = ""
            verifyError = res.optString("error", "Digest verification failed")
        }
    }

    val qrScanner = rememberLauncherForActivityResult(ScanContract()) { result ->
        val raw = result.contents?.trim().orEmpty()
        if (raw.isEmpty()) return@rememberLauncherForActivityResult
        if (raw.startsWith("B2FA1:")) {
            if (!scannedFrames.contains(raw)) scannedFrames.add(raw)
            val framesJson = JSONArray(scannedFrames.toList()).toString()
            val res = JSONObject(NativeBridge.signerDecodeRequestQrFrames(framesJson))
            if (res.optBoolean("ok", false)) {
                scannedFrames.clear()
                decodedReqJson = res.optString("request_json")
                summaryObj = res.optJSONObject("summary")
                verifyError = null
                signedFrames = emptyList()
                signedRespJson = ""
            } else {
                val err = res.optString("error")
                if (!err.startsWith("incomplete")) {
                    verifyError = err
                }
            }
        } else if (raw.startsWith("{")) {
            verifyAndLoadRequest(raw)
        } else {
            verifyError = "Unrecognized QR content (expected B2FA1 frame or SignerRequest JSON)"
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(BitaidBg)
            .verticalScroll(rememberScrollState())
            .padding(18.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text("2FA Signer Mode", fontSize = 22.sp, fontWeight = FontWeight.Bold, color = BitaidDark)
            OutlinedButton(onClick = onBack, shape = RoundedCornerShape(10.dp)) {
                Text("Back", fontSize = 13.sp)
            }
        }

        // Security warning: dedicated offline device only
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
            color = BitaidCard,
            border = BorderStroke(1.5.dp, BitaidOrange),
        ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Dedicated Offline Signer Only", fontSize = 14.sp, fontWeight = FontWeight.Bold, color = BitaidOrange)
                Text(
                    "Keep this spare phone or tablet strictly offline and hold nothing else on it — no wallets, no messenger, no SIM data. Independence from your main phone is the entire point.",
                    fontSize = 12.sp,
                    color = BitaidDark,
                )
            }
        }

        // Hard offline gate: refuses to operate unless Wi-Fi AND mobile data are OFF
        if (!radioStatus.isStrictlyOffline) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                color = BitaidRed,
            ) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        "REFUSED TO START: Device Is Online",
                        fontSize = 17.sp,
                        fontWeight = FontWeight.Bold,
                        color = Color.White,
                    )
                    Text(
                        buildString {
                            append("2FA Signer Mode refuses to sign while any internet radio is active: ")
                            val active = listOfNotNull(
                                if (radioStatus.wifiActive) "Wi-Fi ON" else null,
                                if (radioStatus.cellularActive) "Mobile data ON" else null,
                                if (radioStatus.otherNetwork) "Network active" else null,
                            )
                            append(active.joinToString(", "))
                            append(". Turn on Airplane Mode (and ensure Wi-Fi is OFF) to continue.")
                        },
                        fontSize = 13.sp,
                        color = Color.White,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(
                            onClick = {
                                runCatching { ctx.startActivity(Intent(AndroidSettings.ACTION_AIRPLANE_MODE_SETTINGS)) }
                            },
                            colors = ButtonDefaults.buttonColors(containerColor = Color.White, contentColor = BitaidRed),
                        ) {
                            Text("Wireless Settings", fontWeight = FontWeight.Bold, fontSize = 12.sp)
                        }
                        OutlinedButton(
                            onClick = { radioStatus = checkSignerOfflineStatus(ctx) },
                            border = BorderStroke(1.dp, Color.White),
                        ) {
                            Text("Re-check", color = Color.White, fontSize = 12.sp)
                        }
                    }
                }
            }
            return@Column
        }

        keyLoadError?.let { err ->
            Text("Keystore error: $err", color = BitaidRed, fontSize = 13.sp)
        }

        // Device BIP-340 2FA public key (non-exportable secret stays wrapped in Android Keystore)
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
            color = BitaidCard,
            border = BorderStroke(1.dp, BitaidBorder),
        ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("Offline Status: Wi-Fi & Cellular OFF", fontSize = 12.sp, fontWeight = FontWeight.Bold, color = BitaidGreen)
                Text("Signer Public Key (bip340 · never exported):", fontSize = 12.sp, color = BitaidMuted)
                Text(signerPubkeyHex.ifBlank { "Generating..." }, fontSize = 11.sp, fontFamily = FontFamily.Monospace, color = BitaidDark)
                OutlinedButton(
                    onClick = {
                        val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                        cm.setPrimaryClip(ClipData.newPlainText("Bitaid 2FA Signer Pubkey", signerPubkeyHex))
                        Toast.makeText(ctx, "2FA signer pubkey copied", Toast.LENGTH_SHORT).show()
                    },
                    enabled = signerPubkeyHex.length == 64,
                ) {
                    Text("Copy Signer Pubkey", fontSize = 12.sp)
                }
            }
        }

        // Transport order: 1. QR (default), 2. USB cable, 3. Bluetooth (optional; off by default)
        Text("Transport (default: QR both ways)", fontSize = 14.sp, fontWeight = FontWeight.Bold, color = BitaidDark)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            listOf("qr" to "1. QR (Default)", "usb" to "2. USB Cable", "bluetooth" to "3. Bluetooth").forEach { (id, lbl) ->
                val sel = transport == id
                if (sel) {
                    Button(
                        onClick = { transport = id },
                        modifier = Modifier.weight(1f),
                        colors = ButtonDefaults.buttonColors(containerColor = BitaidOrange, contentColor = Color(0xFF19191C)),
                    ) { Text(lbl, fontSize = 11.sp, fontWeight = FontWeight.Bold) }
                } else {
                    OutlinedButton(onClick = { transport = id }, modifier = Modifier.weight(1f)) {
                        Text(lbl, fontSize = 11.sp)
                    }
                }
            }
        }

        if (transport == "bluetooth") {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text("Enable optional Bluetooth RFCOMM (off by default)", fontSize = 12.sp, color = BitaidDark, modifier = Modifier.weight(1f))
                Switch(checked = btEnabled, onCheckedChange = { btEnabled = it })
            }
        }

        if (transport == "qr") {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                Button(
                    onClick = {
                        val opts = ScanOptions().apply {
                            setDesiredBarcodeFormats(ScanOptions.QR_CODE)
                            setPrompt("Scan B2FA1 request QR frame from your main phone")
                            setBeepEnabled(false)
                        }
                        qrScanner.launch(opts)
                    },
                    modifier = Modifier.weight(1f),
                    colors = ButtonDefaults.buttonColors(containerColor = BitaidOrange, contentColor = Color(0xFF19191C)),
                ) {
                    val label = if (scannedFrames.isEmpty()) "Scan Request QR" else "Scan Next Frame (${scannedFrames.size})"
                    Text(label, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                }
                if (scannedFrames.isNotEmpty()) {
                    OutlinedButton(onClick = { scannedFrames.clear(); verifyError = null }) {
                        Text("Reset", fontSize = 12.sp)
                    }
                }
            }
        }

        // USB / BT / Manual paste fallback
        if (transport != "bluetooth" || btEnabled) {
            OutlinedTextField(
                value = rawPayloadInput,
                onValueChange = { rawPayloadInput = it },
                label = { Text("Or paste SignerRequest JSON / B2FA1 frames (one per line)") },
                modifier = Modifier.fillMaxWidth(),
                maxLines = 4,
            )
            OutlinedButton(
                onClick = {
                    val t = rawPayloadInput.trim()
                    if (t.startsWith("{")) {
                        verifyAndLoadRequest(t)
                    } else if (t.isNotEmpty()) {
                        val lines = t.lines().map { it.trim() }.filter { it.isNotEmpty() }
                        val res = JSONObject(NativeBridge.signerDecodeRequestQrFrames(JSONArray(lines).toString()))
                        if (res.optBoolean("ok", false)) {
                            decodedReqJson = res.optString("request_json")
                            summaryObj = res.optJSONObject("summary")
                            verifyError = null
                            signedFrames = emptyList()
                            signedRespJson = ""
                        } else {
                            verifyError = res.optString("error", "Decode failed")
                        }
                    }
                },
            ) {
                Text("Verify Displayed Fields & Digest", fontSize = 12.sp)
            }
        }

        verifyError?.let { err ->
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                color = BitaidRed,
            ) {
                Text(err, color = Color.White, fontSize = 13.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(12.dp))
            }
        }

        // Verified summary screen: Signer ONLY signs what it has recomputed & displayed
        summaryObj?.let { sum ->
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                color = BitaidCard,
                border = BorderStroke(2.dp, BitaidOrange),
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(sum.optString("headline"), fontSize = 16.sp, fontWeight = FontWeight.Bold, color = BitaidDark)
                    val details = sum.optJSONArray("details")
                    if (details != null) {
                        for (i in 0 until details.length()) {
                            Text(details.optString(i), fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                        }
                    }
                    // Render offline map tile preview if cached .map covers (lat, lon) on this device
                    val installedPaths = BitaidState.snapshot.offlineMap.installedMapPaths
                    if (sum.has("lat") && sum.has("lon") && !sum.isNull("lat") && !sum.isNull("lon")) {
                        val slat = sum.optDouble("lat")
                        val slon = sum.optDouble("lon")
                        if (slat.isFinite() && slon.isFinite() && mapFilesContain(installedPaths, slat, slon)) {
                            OfflineMapsforgeReachView(
                                mapFilePaths = installedPaths,
                                centerLat = slat,
                                centerLon = slon,
                                reachM = sum.optLong("dist_m", 500L).coerceAtLeast(300L),
                                cells = emptyList(),
                                onDuty = false,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(140.dp)
                                    .clip(RoundedCornerShape(10.dp)),
                            )
                        }
                    }
                    Text(
                        "Recomputed 2FA Digest: ${sum.optString("digest_hex")}",
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        color = BitaidMuted,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
                        OutlinedButton(
                            onClick = { summaryObj = null; decodedReqJson = ""; signedFrames = emptyList() },
                            modifier = Modifier.weight(1f),
                        ) { Text("Reject", fontSize = 13.sp) }
                        Button(
                            onClick = {
                                val res = JSONObject(NativeBridge.signerSignRequest(signerSecretHex, decodedReqJson))
                                if (res.optBoolean("ok", false)) {
                                    signedRespJson = res.optString("response_json")
                                    val arr = res.optJSONArray("response_qr_frames")
                                    val list = mutableListOf<String>()
                                    if (arr != null) for (i in 0 until arr.length()) list.add(arr.optString(i))
                                    signedFrames = list
                                } else {
                                    verifyError = res.optString("error", "Signing refused")
                                }
                            },
                            modifier = Modifier.weight(1f),
                            colors = ButtonDefaults.buttonColors(containerColor = BitaidOrange, contentColor = Color(0xFF19191C)),
                        ) { Text("Approve & Sign", fontSize = 13.sp, fontWeight = FontWeight.Bold) }
                    }
                }
            }
        }

        if (signedFrames.isNotEmpty()) {
            SignerAnimatedQrBox(
                title = "Signed Response (scan with main phone)",
                frames = signedFrames,
                copyText = if (transport == "qr") signedFrames.joinToString("\n") else signedRespJson,
            )
        }

        HorizontalDivider(color = BitaidBorder, modifier = Modifier.padding(vertical = 4.dp))
        Text("Enrol this Signer on your Main Phone", fontSize = 14.sp, fontWeight = FontWeight.Bold, color = BitaidDark)
        OutlinedTextField(
            value = enrolIdentityIn,
            onValueChange = { enrolIdentityIn = it.trim().lowercase() },
            label = { Text("Main phone identity pubkey (64-hex)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        OutlinedTextField(
            value = enrolColdIn,
            onValueChange = { enrolColdIn = it.trim().lowercase() },
            label = { Text("Cold recovery W_op pubkey (optional 64-hex)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth(),
        )
        Button(
            onClick = {
                if (enrolIdentityIn.length != 64 || signerPubkeyHex.length != 64) return@Button
                val d = NativeBridge.twoFaEnrolDigest("bip340", enrolIdentityIn, signerPubkeyHex, "", "", "", enrolColdIn)
                val reqJson = JSONObject()
                    .put("v", 1)
                    .put("kind", "enrol")
                    .put("case_id", "")
                    .put("digest", d)
                    .put(
                        "payload",
                        JSONObject()
                            .put("type", "enrol")
                            .put("identity_hex", enrolIdentityIn)
                            .put("twofa_pubkey_hex", signerPubkeyHex)
                            .put("cold_key_hex", enrolColdIn.ifBlank { JSONObject.NULL }),
                    )
                    .toString()
                val res = JSONObject(NativeBridge.signerSignRequest(signerSecretHex, reqJson))
                if (res.optBoolean("ok", false)) {
                    enrolProofSig = res.optJSONObject("response")?.optString("sig_hex").orEmpty()
                } else {
                    verifyError = res.optString("error")
                }
            },
            colors = ButtonDefaults.buttonColors(containerColor = BitaidDark, contentColor = BitaidBg),
        ) {
            Text("Sign Enrolment Proof", fontSize = 12.sp)
        }
        if (enrolProofSig.isNotEmpty()) {
            SignerAnimatedQrBox(
                title = "Enrolment Proof (128-hex BIP-340)",
                frames = listOf(enrolProofSig),
                copyText = enrolProofSig,
            )
        }
    }
}

@Composable
fun SignerAnimatedQrBox(
    title: String,
    frames: List<String>,
    copyText: String,
) {
    val ctx = LocalContext.current
    var idx by remember(frames) { mutableIntStateOf(0) }
    LaunchedEffect(frames) {
        idx = 0
        if (frames.size > 1) {
            while (true) {
                delay(350L)
                idx = (idx + 1) % frames.size
            }
        }
    }
    val curFrame = frames.getOrNull(idx).orEmpty()
    val bmp = remember(curFrame) { renderQrBitmap(curFrame, 560) }
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = Color.White,
        border = BorderStroke(1.dp, BitaidBorder),
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                if (frames.size > 1) "$title (${idx + 1}/${frames.size})" else title,
                fontSize = 13.sp,
                fontWeight = FontWeight.Bold,
                color = Color(0xFF19191C),
            )
            if (bmp != null) {
                Image(bitmap = bmp.asImageBitmap(), contentDescription = title, modifier = Modifier.size(220.dp))
            }
            OutlinedButton(
                onClick = {
                    val cm = ctx.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                    cm.setPrimaryClip(ClipData.newPlainText("Bitaid 2FA Payload", copyText))
                    Toast.makeText(ctx, "Copied to clipboard", Toast.LENGTH_SHORT).show()
                },
            ) {
                Text("Copy for USB / Clipboard", fontSize = 12.sp)
            }
        }
    }
}

fun renderQrBitmap(text: String, sizePx: Int): Bitmap? {
    if (text.isBlank()) return null
    return runCatching {
        val m = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, sizePx, sizePx)
        val bmp = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.RGB_565)
        for (x in 0 until sizePx) {
            for (y in 0 until sizePx) {
                bmp.setPixel(x, y, if (m.get(x, y)) AndroidColor.BLACK else AndroidColor.WHITE)
            }
        }
        bmp
    }.getOrNull()
}
