package com.bitaid.app.ui

import android.graphics.Bitmap
import android.graphics.Color as AndroidColor
import android.view.View
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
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
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import com.journeyapps.barcodescanner.BarcodeCallback
import com.journeyapps.barcodescanner.BarcodeResult
import com.journeyapps.barcodescanner.DecoratedBarcodeView
import com.journeyapps.barcodescanner.DefaultDecoderFactory

/**
 * Screen 1 (`design/Main.dc.html`): Role choice ("Ask for help" vs "Help others").
 */
@Composable
fun RoleChoiceScreen(
    selectedRole: String,
    onSelectRole: (String) -> Unit,
    onContinue: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(BitaidBg)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 24.dp, vertical = 40.dp),
    ) {
        BitaidLogoLockup()
        Spacer(Modifier.height(40.dp))
        Text(
            text = "How will you use Bitaid?",
            fontSize = 28.sp,
            fontWeight = FontWeight.SemiBold,
            color = BitaidDark,
            lineHeight = 33.sp,
        )
        Spacer(Modifier.height(8.dp))
        Text(
            text = "You can change this later, or use both with a tab at the bottom.",
            fontSize = 15.sp,
            color = BitaidMuted,
            lineHeight = 22.sp,
        )
        Spacer(Modifier.height(28.dp))

        RoleOptionCard(
            title = "Ask for help",
            subtitle = "One gesture calls nearby responders and pays them from escrows you set up once.",
            selected = selectedRole == "caller",
            icon = { BitaidCallerIcon(size = 60.dp) },
            onClick = { onSelectRole("caller") },
        )
        Spacer(Modifier.height(14.dp))
        RoleOptionCard(
            title = "Help others",
            subtitle = "Go on duty, get alerts near you, and earn the offer when you respond.",
            selected = selectedRole == "responder",
            icon = { BitaidShieldIcon(size = 60.dp) },
            onClick = { onSelectRole("responder") },
        )

        Spacer(Modifier.height(16.dp))

        // Plain-English companion guideline + expandable non-custodial escrow explainer (role-aware per §7.2 & B.4)
        var showHowItWorks by remember { mutableStateOf(false) }
        val isCallerRole = selectedRole == "caller"
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            color = BitaidCard,
            border = BorderStroke(1.dp, BitaidBorder),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { showHowItWorks = !showHowItWorks }
                    .padding(horizontal = 16.dp, vertical = 14.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = if (isCallerRole) "No PC required (Home Node optional)" else "Needs Bitaid Home Node on a PC",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = BitaidDark,
                        modifier = Modifier.weight(1f),
                    )
                    Text(
                        text = if (showHowItWorks) "Hide ▴" else "How it works ▾",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = BitaidOrange,
                    )
                }
                    Text(
                        text = if (isCallerRole) {
                            "Callers can start with just this phone + the Oracle (1-device), pair with a Home Node (2-of-2), or add a friend/family node or backup delegate (2-of-3) so even a smashed phone mid-alert still locks your escrow."
                        } else {
                            "Responders pair this phone with a Home Node running Bitcoin Core (2-of-2) so neither device alone can move your bond and your PC audits the chain trustlessly."
                        },
                        fontSize = 12.sp,
                        color = BitaidMuted,
                        lineHeight = 17.sp,
                    )
                    if (showHowItWorks) {
                        Spacer(Modifier.height(6.dp))
                        EscrowChestDiagram()
                        Spacer(Modifier.height(6.dp))
                        Text(
                            text = if (isCallerRole) "1. Your key options (1+Oracle, 2-of-2, or 2-of-3)" else "1. Why two devices for responders?",
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Bold,
                            color = BitaidDark,
                        )
                        Text(
                            text = if (isCallerRole) {
                                "You do not need a PC to ask for help: a single phone key + Oracle works out of the box. You can also pair Phone + Home Node (2-of-2; funds stay recoverable via backup/cold wallet), or add a 3rd backup device — another device of your own, a friend/family Bitaid node, or a bonded delegate (2-of-3, recommended) — so losing your phone mid-emergency still lets the other two lock your escrow."
                            } else {
                                "Your phone goes into the street; your Home Node stays safely at home running Bitcoin Core. Together they form a 2-of-2 key pair: a stolen phone alone cannot spend your bond, and a hacked PC alone cannot spend it either."
                            },
                            fontSize = 12.sp,
                            color = BitaidMuted,
                            lineHeight = 17.sp,
                        )
                        Spacer(Modifier.height(2.dp))
                        Text(
                            text = "2. Non-custodial escrow (pre-signed Bitcoin contract)",
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Bold,
                            color = BitaidDark,
                        )
                        Text(
                            text = "No third party can unilaterally steal or redirect your Bitcoin: every spend path is pre-signed by your keys, and a timelock (hourglass) always lets your cold wallet recover idle funds if the Oracle vanishes. Trade-off while locked: you cannot withdraw unilaterally during an active case until it settles or the timelock expires, and in a dispute the Oracle's attestation picks which pre-signed payout executes.",
                            fontSize = 12.sp,
                            color = BitaidMuted,
                            lineHeight = 17.sp,
                        )
                    Spacer(Modifier.height(2.dp))
                    Text(
                        text = "3. Next steps",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.Bold,
                        color = BitaidDark,
                    )
                    Text(
                        text = if (isCallerRole) {
                            "Connect to a Core (your own Home Node on test runs, or light-client worker sampling once live) → grant permissions → fund your escrow."
                        } else {
                            "Start Bitaid Home Node on your PC → scan its QR code on the next screen → grant permissions → fund your responder bond."
                        },
                        fontSize = 12.sp,
                        color = BitaidMuted,
                        lineHeight = 17.sp,
                    )
                }
            }
        }

        Spacer(Modifier.weight(1f, fill = true))
        Spacer(Modifier.height(24.dp))

        Button(
            onClick = onContinue,
            modifier = Modifier
                .fillMaxWidth()
                .height(56.dp),
            shape = RoundedCornerShape(16.dp),
            colors = ButtonDefaults.buttonColors(containerColor = BitaidDark, contentColor = BitaidBg),
        ) {
            Text("Continue", color = BitaidBg, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
        }
        Spacer(Modifier.height(12.dp))
        Text(
            text = "Next: connect this phone to your home node",
            fontSize = 13.sp,
            color = BitaidMuted,
            textAlign = TextAlign.Center,
            modifier = Modifier.fillMaxWidth(),
        )
    }
}

@Composable
private fun EscrowChestDiagram() {
    val ink = BitaidDark
    val glow = BitaidOrange
    Column(
        modifier = Modifier.fillMaxWidth(),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Canvas(
            modifier = Modifier
                .fillMaxWidth()
                .height(104.dp),
        ) {
            val w = size.width
            val h = size.height
            val cx = w * 0.5f
            val stroke = Stroke(width = 2.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)
            val thin = Stroke(width = 1.5.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round)

            // Warm glow inside cracked-open chest
            drawCircle(
                brush = Brush.radialGradient(
                    colors = listOf(glow.copy(alpha = 0.42f), glow.copy(alpha = 0.0f)),
                    center = Offset(cx, h * 0.52f),
                    radius = h * 0.42f,
                ),
                radius = h * 0.42f,
                center = Offset(cx, h * 0.52f),
            )

            // Light rays shining upward from the cracked lid
            val rays = listOf(-0.18f to 0.24f, -0.09f to 0.16f, 0.09f to 0.16f, 0.18f to 0.24f)
            rays.forEach { (dx, topY) ->
                drawLine(
                    color = glow,
                    start = Offset(cx + w * dx * 0.45f, h * 0.46f),
                    end = Offset(cx + w * dx * 0.85f, h * topY),
                    strokeWidth = 1.6.dp.toPx(),
                    cap = StrokeCap.Round,
                )
            }

            // Hourglass (timelock) on top of chest
            val hgTop = h * 0.08f
            val hgBot = h * 0.34f
            val hgMid = (hgTop + hgBot) * 0.5f
            val hgHalf = h * 0.095f
            drawLine(ink, Offset(cx - hgHalf, hgTop), Offset(cx + hgHalf, hgTop), strokeWidth = 2.dp.toPx(), cap = StrokeCap.Round)
            drawLine(ink, Offset(cx - hgHalf, hgBot), Offset(cx + hgHalf, hgBot), strokeWidth = 2.dp.toPx(), cap = StrokeCap.Round)
            val hgPath = Path().apply {
                moveTo(cx - hgHalf * 0.85f, hgTop)
                lineTo(cx + hgHalf * 0.85f, hgTop)
                lineTo(cx, hgMid)
                close()
                moveTo(cx, hgMid)
                lineTo(cx + hgHalf * 0.85f, hgBot)
                lineTo(cx - hgHalf * 0.85f, hgBot)
                close()
            }
            drawPath(hgPath, color = ink, style = thin)
            // Sand inside bottom bulb
            val sandPath = Path().apply {
                moveTo(cx, hgMid + (hgBot - hgMid) * 0.38f)
                lineTo(cx + hgHalf * 0.55f, hgBot - 1.dp.toPx())
                lineTo(cx - hgHalf * 0.55f, hgBot - 1.dp.toPx())
                close()
            }
            drawPath(sandPath, color = glow)

            // Chest base + semi-open lid
            val chestW = h * 0.72f
            val chestL = cx - chestW * 0.5f
            val chestTop = h * 0.54f
            val chestH = h * 0.36f
            // Slightly tilted open lid
            val lidPath = Path().apply {
                moveTo(chestL, chestTop - h * 0.04f)
                lineTo(chestL + chestW * 0.08f, chestTop - h * 0.16f)
                lineTo(chestL + chestW * 0.92f, chestTop - h * 0.16f)
                lineTo(chestL + chestW, chestTop - h * 0.04f)
                close()
            }
            drawPath(lidPath, color = ink, style = stroke)
            // Glowing crack between lid and base
            drawLine(glow, Offset(chestL + 3.dp.toPx(), chestTop - h * 0.015f), Offset(chestL + chestW - 3.dp.toPx(), chestTop - h * 0.015f), strokeWidth = 2.5.dp.toPx(), cap = StrokeCap.Round)
            // Chest body
            drawRoundRect(
                color = ink,
                topLeft = Offset(chestL, chestTop),
                size = Size(chestW, chestH),
                cornerRadius = CornerRadius(5.dp.toPx(), 5.dp.toPx()),
                style = stroke,
            )

            // Two keyholes on front of chest
            listOf(cx - chestW * 0.22f, cx + chestW * 0.22f).forEach { kx ->
                drawCircle(color = glow, radius = 3.2.dp.toPx(), center = Offset(kx, chestTop + chestH * 0.42f))
                drawLine(glow, Offset(kx, chestTop + chestH * 0.46f), Offset(kx, chestTop + chestH * 0.70f), strokeWidth = 2.2.dp.toPx(), cap = StrokeCap.Round)
            }

            // Left hand + key (Your Key(s))
            val lBowX = chestL - h * 0.48f
            val keyY = chestTop + chestH * 0.48f
            // Minimalist hand grip arc behind left key
            drawCircle(color = ink, radius = 7.dp.toPx(), center = Offset(lBowX - 9.dp.toPx(), keyY), style = thin)
            // Key bow + shaft + teeth pointing right
            drawCircle(color = glow, radius = 5.5.dp.toPx(), center = Offset(lBowX, keyY), style = stroke)
            drawLine(glow, Offset(lBowX + 5.5.dp.toPx(), keyY), Offset(chestL - 9.dp.toPx(), keyY), strokeWidth = 2.dp.toPx(), cap = StrokeCap.Round)
            drawLine(glow, Offset(chestL - 15.dp.toPx(), keyY), Offset(chestL - 15.dp.toPx(), keyY + 5.dp.toPx()), strokeWidth = 2.dp.toPx(), cap = StrokeCap.Round)
            drawLine(glow, Offset(chestL - 10.dp.toPx(), keyY), Offset(chestL - 10.dp.toPx(), keyY + 4.dp.toPx()), strokeWidth = 2.dp.toPx(), cap = StrokeCap.Round)

            // Right hand + key (Oracle Key)
            val rBowX = chestL + chestW + h * 0.48f
            drawCircle(color = ink, radius = 7.dp.toPx(), center = Offset(rBowX + 9.dp.toPx(), keyY), style = thin)
            drawCircle(color = ink, radius = 5.5.dp.toPx(), center = Offset(rBowX, keyY), style = stroke)
            drawLine(ink, Offset(rBowX - 5.5.dp.toPx(), keyY), Offset(chestL + chestW + 9.dp.toPx(), keyY), strokeWidth = 2.dp.toPx(), cap = StrokeCap.Round)
            drawLine(ink, Offset(chestL + chestW + 15.dp.toPx(), keyY), Offset(chestL + chestW + 15.dp.toPx(), keyY + 5.dp.toPx()), strokeWidth = 2.dp.toPx(), cap = StrokeCap.Round)
            drawLine(ink, Offset(chestL + chestW + 10.dp.toPx(), keyY), Offset(chestL + chestW + 10.dp.toPx(), keyY + 4.dp.toPx()), strokeWidth = 2.dp.toPx(), cap = StrokeCap.Round)
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text("Your key(s)", fontSize = 10.sp, fontWeight = FontWeight.SemiBold, color = BitaidOrange)
            Text("Timelock + 2-key escrow", fontSize = 10.sp, fontWeight = FontWeight.SemiBold, color = BitaidMuted)
            Text("Oracle key", fontSize = 10.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
        }
    }
}

@Composable
private fun RoleOptionCard(
    title: String,
    subtitle: String,
    selected: Boolean,
    icon: @Composable () -> Unit,
    onClick: () -> Unit,
) {
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(18.dp))
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(18.dp),
        color = BitaidCard,
        border = BorderStroke(2.dp, if (selected) BitaidOrange else BitaidBorder),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 20.dp, vertical = 18.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            icon()
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(
                    text = title,
                    fontSize = 18.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = BitaidDark,
                )
                Text(
                    text = subtitle,
                    fontSize = 14.sp,
                    color = BitaidMuted,
                    lineHeight = 20.sp,
                )
            }
        }
    }
}

/**
 * Screen 2 (`design/Pair.dc.html`): Pair by QR (`app_light.txt`) with live 4-item checklist,
 * clipboard paste, and manual entry fallback.
 */
@Composable
fun PairByQrScreen(
    hasCameraPermission: Boolean,
    hasPeer: Boolean,
    hasCoreKey: Boolean,
    hasTipSources: Boolean,
    hasAnchor: Boolean,
    hasWallet: Boolean,
    phonePaired: Boolean,
    pairingInProgress: Boolean,
    pairingError: String?,
    phonePubkeyHex: String,
    form: AppFormState,
    onFormChange: (AppFormState) -> Unit,
    onCopyPhonePubkey: () -> Unit,
    onBack: () -> Unit,
    onRequestCameraPermission: () -> Unit,
    onQrScanned: (String) -> Unit,
    onPasteClipboard: () -> Unit,
    onManualSaveAndPair: (walletUrl: String, pairToken: String) -> Unit,
    onContinue: () -> Unit,
    onSkipPairingContinue: () -> Unit,
) {
    val allCoreFilled = hasPeer && hasCoreKey
    var lastScanned by remember { mutableStateOf("") }
    var showManualForm by remember { mutableStateOf(false) }
    var showSkipFallback by remember { mutableStateOf(false) }
    var manualWallet by remember { mutableStateOf("") }
    var manualPairTok by remember { mutableStateOf("") }
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(BitaidBg)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 24.dp, vertical = 32.dp),
    ) {
        Text(
            text = "‹ Back",
            fontSize = 16.sp,
            fontWeight = FontWeight.Medium,
            color = BitaidDark,
            modifier = Modifier
                .clickable(onClick = onBack)
                .padding(vertical = 6.dp),
        )
        Spacer(Modifier.height(10.dp))
        Text(
            text = "Connect to your home node",
            fontSize = 27.sp,
            fontWeight = FontWeight.SemiBold,
            color = BitaidDark,
            lineHeight = 32.sp,
        )
        Spacer(Modifier.height(8.dp))
        Text(
            text = "Your home node checks the chain for this phone. On your computer, open Bitaid and choose Pair a phone. Point the camera at the code it shows.",
            fontSize = 15.sp,
            color = BitaidMuted,
            lineHeight = 22.sp,
        )
        Spacer(Modifier.height(22.dp))

        // Dark viewfinder card with embedded camera preview + orange brackets (`design/Pair.dc.html`)
        // square, as wide as the screen allows (capped on tablets): a wide, short strip cropped the
        // camera image and magnified it, so the code had to be held far away to fit the decode area
        Box(
            modifier = Modifier
                .align(Alignment.CenterHorizontally)
                .widthIn(max = 420.dp)
                .fillMaxWidth()
                .aspectRatio(1f)
                .clip(RoundedCornerShape(22.dp))
                .background(
                    Brush.radialGradient(
                        colors = listOf(Color(0xFF2A2A2E), BitaidAlwaysDark),
                    )
                )
                .then(
                    if (!hasCameraPermission) {
                        Modifier.clickable(onClick = onRequestCameraPermission)
                    } else {
                        Modifier
                    }
                ),
            contentAlignment = Alignment.Center,
        ) {
            if (hasCameraPermission) {
                EmbeddedQrScannerView(
                    modifier = Modifier.fillMaxSize(),
                    onScanned = { raw ->
                        if (raw.isNotBlank() && raw != lastScanned) {
                            lastScanned = raw
                            onQrScanned(raw)
                        }
                    },
                )
            }
            Canvas(modifier = Modifier.fillMaxSize(0.86f)) {
                val w = size.width
                val h = size.height
                val arm = 32.dp.toPx()
                val sw = 4.dp.toPx()
                // 4 orange corner brackets
                drawLine(BitaidOrange, Offset(0f, arm), Offset(0f, 0f), sw, StrokeCap.Round)
                drawLine(BitaidOrange, Offset(0f, 0f), Offset(arm, 0f), sw, StrokeCap.Round)
                drawLine(BitaidOrange, Offset(w - arm, 0f), Offset(w, 0f), sw, StrokeCap.Round)
                drawLine(BitaidOrange, Offset(w, 0f), Offset(w, arm), sw, StrokeCap.Round)
                drawLine(BitaidOrange, Offset(0f, h - arm), Offset(0f, h), sw, StrokeCap.Round)
                drawLine(BitaidOrange, Offset(0f, h), Offset(arm, h), sw, StrokeCap.Round)
                drawLine(BitaidOrange, Offset(w - arm, h), Offset(w, h), sw, StrokeCap.Round)
                drawLine(BitaidOrange, Offset(w, h - arm), Offset(w, h), sw, StrokeCap.Round)
                // Horizontal scan line
                drawLine(BitaidOrange, Offset(14.dp.toPx(), h / 2f), Offset(w - 14.dp.toPx(), h / 2f), 2.dp.toPx(), StrokeCap.Round)
            }
            Text(
                text = when {
                    !hasCameraPermission -> "Tap to allow camera and scan"
                    allCoreFilled -> "Code scanned ✓"
                    else -> "Looking for a code..."
                },
                fontSize = 13.sp,
                color = Color(0xFFF5F4F1),
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .padding(bottom = 14.dp)
                    .clip(RoundedCornerShape(99.dp))
                    .background(BitaidAlwaysDark.copy(alpha = 0.65f))
                    .padding(horizontal = 12.dp, vertical = 4.dp),
            )
        }

        Spacer(Modifier.height(20.dp))
        Text(
            text = "Connection & pairing status",
            fontSize = 13.sp,
            fontWeight = FontWeight.SemiBold,
            color = BitaidMuted,
        )
        Spacer(Modifier.height(10.dp))

        // Two primary setup checks: Home node found -> This phone registered
        PairingCheckRow("Home node found", allCoreFilled)
        PairingCheckRow(
            label = when {
                phonePaired -> "This phone registered"
                pairingInProgress -> "Registering this phone with your home node…"
                else -> "This phone registered"
            },
            checked = phonePaired,
            loading = pairingInProgress,
        )
        if (!pairingError.isNullOrBlank() && !phonePaired) {
            Text(
                text = "Auto-pairing note: $pairingError",
                fontSize = 12.sp,
                color = BitaidRed,
                modifier = Modifier.padding(top = 4.dp, bottom = 4.dp),
            )
        }

        Spacer(Modifier.height(6.dp))
        PairingCheckRow("Two second opinions (tip sources)", hasTipSources)
        PairingCheckRow("Starting block (anchor)", hasAnchor)
        PairingCheckRow(if (hasWallet) "Wallet configured" else "Wallet (optional / manual)", hasWallet)

        Spacer(Modifier.height(18.dp))
        if (allCoreFilled && phonePaired) {
            Button(
                onClick = onContinue,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(54.dp),
                shape = RoundedCornerShape(16.dp),
                colors = ButtonDefaults.buttonColors(containerColor = BitaidOrange, contentColor = Color.White),
            ) {
                Text("Continue", color = Color.White, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
            }
            Spacer(Modifier.height(10.dp))
        } else if (allCoreFilled && !phonePaired) {
            OutlinedButton(
                onClick = { showSkipFallback = !showSkipFallback },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(50.dp),
                shape = RoundedCornerShape(16.dp),
                border = BorderStroke(1.5.dp, BitaidOrange),
            ) {
                Text(
                    if (showSkipFallback) "Hide manual pairing QR" else "Skip for now (pair manually later)",
                    color = BitaidDark,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                )
            }
            if (showSkipFallback) {
                Spacer(Modifier.height(10.dp))
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = BitaidCard,
                    border = BorderStroke(1.dp, BitaidBorder),
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            "Manual fallback (PC_24)",
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Bold,
                            color = BitaidDark,
                        )
                        Text(
                            "Copy this phone's key and paste it into PC_24 (or sh scripts/net_pc.sh pair <key>) so your home node gives this phone priority rate limits.",
                            fontSize = 12.sp,
                            color = BitaidMuted,
                        )
                        if (phonePubkeyHex.isNotBlank()) {
                            val qrBmp = remember(phonePubkeyHex) {
                                runCatching {
                                    val m = QRCodeWriter().encode(phonePubkeyHex, BarcodeFormat.QR_CODE, 420, 420)
                                    val bmp = Bitmap.createBitmap(420, 420, Bitmap.Config.RGB_565)
                                    for (x in 0 until 420) {
                                        for (y in 0 until 420) {
                                            bmp.setPixel(x, y, if (m.get(x, y)) AndroidColor.BLACK else AndroidColor.WHITE)
                                        }
                                    }
                                    bmp
                                }.getOrNull()
                            }
                            if (qrBmp != null) {
                                Image(
                                    bitmap = qrBmp.asImageBitmap(),
                                    contentDescription = "This phone's public key QR",
                                    modifier = Modifier.size(190.dp),
                                )
                            }
                            Text(
                                text = phonePubkeyHex,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace,
                                color = BitaidDark,
                                textAlign = TextAlign.Center,
                            )
                            OutlinedButton(
                                onClick = onCopyPhonePubkey,
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(12.dp),
                            ) {
                                Text("Copy this phone's key", color = BitaidDark, fontWeight = FontWeight.SemiBold)
                            }
                        }
                        Button(
                            onClick = onSkipPairingContinue,
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(12.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = BitaidDark, contentColor = BitaidBg),
                        ) {
                            Text("Continue without pairing", fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }
            Spacer(Modifier.height(10.dp))
        }

        OutlinedButton(
            onClick = onPasteClipboard,
            modifier = Modifier
                .fillMaxWidth()
                .height(50.dp),
            shape = RoundedCornerShape(16.dp),
            border = BorderStroke(1.5.dp, BitaidBorder),
        ) {
            Text("Paste app_light.txt from clipboard", color = BitaidDark, fontSize = 15.sp, fontWeight = FontWeight.Medium)
        }
        Spacer(Modifier.height(10.dp))
        OutlinedButton(
            onClick = { showManualForm = !showManualForm },
            modifier = Modifier
                .fillMaxWidth()
                .height(52.dp),
            shape = RoundedCornerShape(16.dp),
            border = BorderStroke(2.dp, BitaidDark),
        ) {
            Text(
                if (showManualForm) "Hide manual form" else "Enter the details by hand",
                color = BitaidDark,
                fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold,
            )
        }
        if (showManualForm) {
            Spacer(Modifier.height(12.dp))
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
                    Text("Manual home-node details", fontSize = 14.sp, fontWeight = FontWeight.Bold, color = BitaidDark)
                    OutlinedTextField(
                        value = form.peer,
                        onValueChange = { onFormChange(form.copy(peer = it)) },
                        label = { Text("Core peer (.onion:7700)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = form.coreKey,
                        onValueChange = { onFormChange(form.copy(coreKey = it)) },
                        label = { Text("Core pubkey (64 hex)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = form.tipSources,
                        onValueChange = { onFormChange(form.copy(tipSources = it)) },
                        label = { Text("Tip sources (optional)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = form.anchor,
                        onValueChange = { onFormChange(form.copy(anchor = it)) },
                        label = { Text("Anchor height:hash (optional)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = manualWallet,
                        onValueChange = { manualWallet = it },
                        label = { Text("Wallet RPC URL (optional)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    OutlinedTextField(
                        value = manualPairTok,
                        onValueChange = { manualPairTok = it },
                        label = { Text("One-time pair token (optional)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Button(
                        onClick = {
                            onManualSaveAndPair(manualWallet.trim(), manualPairTok.trim())
                            manualPairTok = ""
                        },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = BitaidOrange, contentColor = Color.White),
                    ) {
                        Text("Save & register this phone", fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }
    }
}

@Composable
private fun PairingCheckRow(label: String, checked: Boolean, loading: Boolean = false) {
    Row(
        modifier = Modifier.padding(vertical = 5.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        if (loading && !checked) {
            CircularProgressIndicator(
                modifier = Modifier.size(20.dp),
                strokeWidth = 2.dp,
                color = BitaidOrange,
            )
        } else {
            Box(
                modifier = Modifier
                    .size(20.dp)
                    .clip(CircleShape)
                    .background(if (checked) BitaidStatusGreen else Color.Transparent)
                    .border(2.dp, if (checked) BitaidStatusGreen else Color(0xFFCFCCC4), CircleShape),
                contentAlignment = Alignment.Center,
            ) {
                if (checked) {
                    Text("✓", color = Color.White, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                }
            }
        }
        Text(
            text = label,
            fontSize = 15.sp,
            color = if (checked) BitaidDark else BitaidMuted,
            fontWeight = if (checked) FontWeight.Medium else FontWeight.Normal,
        )
    }
}

/**
 * Responder onboarding equipment check (FaithStandard's POV phone-camera audit):
 * confirms the phone's own camera, microphone, and free storage are ready for POV evidence.
 */
@Composable
fun ResponderEquipmentCheckScreen(
    hasCameraHardware: Boolean,
    hasCameraPermission: Boolean,
    hasMicPermission: Boolean,
    freeStorageMb: Long,
    onBack: () -> Unit,
    onRequestPermissions: () -> Unit,
    onContinue: () -> Unit,
) {
    val storageOk = freeStorageMb >= 500L
    val allReady = hasCameraHardware && hasCameraPermission && hasMicPermission && storageOk
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(BitaidBg)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 24.dp, vertical = 32.dp),
    ) {
        Text(
            text = "‹ Back",
            fontSize = 16.sp,
            fontWeight = FontWeight.Medium,
            color = BitaidDark,
            modifier = Modifier
                .clickable(onClick = onBack)
                .padding(vertical = 6.dp),
        )
        Spacer(Modifier.height(10.dp))
        Text(
            text = "Check your POV camera",
            fontSize = 27.sp,
            fontWeight = FontWeight.SemiBold,
            color = BitaidDark,
            lineHeight = 32.sp,
        )
        Spacer(Modifier.height(8.dp))
        Text(
            text = "Responders record what happens on scene as encrypted evidence. Your phone's own camera and microphone are enough — no separate body-cam required.",
            fontSize = 15.sp,
            color = BitaidMuted,
            lineHeight = 22.sp,
        )
        Spacer(Modifier.height(22.dp))

        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(18.dp),
            color = BitaidCard,
            border = BorderStroke(1.dp, BitaidBorder),
        ) {
            Column(modifier = Modifier.padding(18.dp)) {
                PairingCheckRow(
                    if (hasCameraHardware) "Rear camera detected" else "No rear camera detected",
                    hasCameraHardware,
                )
                PairingCheckRow(
                    if (hasCameraPermission) "Camera access granted" else "Camera access needed for POV recording",
                    hasCameraPermission,
                )
                PairingCheckRow(
                    if (hasMicPermission) "Microphone access granted" else "Microphone access needed for audio track",
                    hasMicPermission,
                )
                PairingCheckRow(
                    "Free storage: ${freeStorageMb} MB (need 500 MB+)",
                    storageOk,
                )
            }
        }

        Spacer(Modifier.weight(1f, fill = true))
        Spacer(Modifier.height(24.dp))

        if (!hasCameraPermission || !hasMicPermission) {
            Button(
                onClick = onRequestPermissions,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(54.dp),
                shape = RoundedCornerShape(16.dp),
                colors = ButtonDefaults.buttonColors(containerColor = BitaidOrange, contentColor = Color.White),
            ) {
                Text("Allow camera & microphone", color = Color.White, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
            }
            Spacer(Modifier.height(10.dp))
        }

        Button(
            onClick = onContinue,
            modifier = Modifier
                .fillMaxWidth()
                .height(54.dp),
            shape = RoundedCornerShape(16.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = if (allReady) BitaidDark else BitaidMuted,
                contentColor = BitaidBg,
            ),
        ) {
            Text(
                if (allReady) "Finish setup" else "Continue anyway",
                color = BitaidBg,
                fontSize = 16.sp,
                fontWeight = FontWeight.SemiBold,
            )
        }
    }
}

@Composable
private fun EmbeddedQrScannerView(
    modifier: Modifier = Modifier,
    onScanned: (String) -> Unit,
) {
    val lifecycleOwner = LocalLifecycleOwner.current
    var scannerView by remember { mutableStateOf<DecoratedBarcodeView?>(null) }

    DisposableEffect(lifecycleOwner, scannerView) {
        val view = scannerView
        if (view != null) {
            view.resume()
        }
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_RESUME -> view?.resume()
                Lifecycle.Event.ON_PAUSE -> view?.pause()
                else -> Unit
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
            view?.pause()
        }
    }

    AndroidView(
        modifier = modifier,
        factory = { ctx ->
            DecoratedBarcodeView(ctx).apply {
                statusView?.visibility = View.GONE
                viewFinder?.visibility = View.GONE
                barcodeView.decoderFactory = DefaultDecoderFactory(listOf(BarcodeFormat.QR_CODE))
                // decode across (nearly) the whole square, not the library's default inner box,
                // so the code is read wherever it sits inside the brackets
                barcodeView.marginFraction = 0.04
                decodeContinuous(object : BarcodeCallback {
                    override fun barcodeResult(result: BarcodeResult?) {
                        val txt = result?.text?.trim().orEmpty()
                        if (txt.isNotEmpty()) {
                            onScanned(txt)
                        }
                    }
                })
                scannerView = this
                resume()
            }
        },
        update = { view ->
            view.statusView?.visibility = View.GONE
            view.viewFinder?.visibility = View.GONE
        },
    )
}
