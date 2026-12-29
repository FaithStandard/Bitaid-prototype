package com.bitaid.app.ui

import android.app.Activity
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Color as AndroidColor
import android.provider.Settings as AndroidSettings
import android.widget.Toast
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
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
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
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
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.bitaid.app.AlertPrompt
import com.bitaid.app.AppSnapshot
import com.bitaid.app.BallotPrompt
import com.bitaid.app.BitaidDeviceAdminReceiver
import com.bitaid.app.FiatDisplay
import com.bitaid.app.FiatQuote
import com.bitaid.app.NativeBridge
import com.bitaid.app.NfcFido2Helper
import com.bitaid.app.OfflineMapStore
import com.bitaid.app.ServiceStatus
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import kotlinx.coroutines.delay

data class AppFormState(
    val name: String = "phone1",
    val peer: String = "",
    val coreKey: String = "",
    val tipSources: String = "",
    val anchor: String = "",
    val bondColdKey: String = "",
    val bondColdOrigin: String = "",
    val wallet: String = "w",
    val pool: String = "bitaid",
    val satScale: String = "1",
    val timeScale: String = "1",
    val lat: String = "",
    val lon: String = "",
    val autoAccept: Boolean = false,
    val autoAcceptAck: Boolean = false,
    val twofaScheme: String = "fido2-es256",
    val twofaPubkeyHex: String = "",
    val twofaCredentialId: String = "",
    val twofaRpId: String = "bitaid",
    val twofaDerivationPath: String = "",
    val reachM: String = "1500",
    val travelMode: String = "walk",
    val maxDistanceM: String = "1000",
    val minDeposit: String = "0",
    val minReward: String = "0",
    val minBounty: String = "1",
    val callerDeposit: Long = 100_000L,
    val callerBounty: Long = 300_000L,
    val callerReward: Long = 600_000L,
    val callerIntervenerPct: Int = 70,
    /** Share of the Success pot allocated to capture (0..50%, default 50%). */
    val callerCapturePct: Int = 50,
    /** Restricted seat class "COUNT:MIN_BOND_SATS:MIN_LABOR", empty = all seats open (default). */
    val callerSeatClass: String = "",
    val sosFallback: String = "hold",
    val normalPin: String = "",
    val duressPin: String = "",
    val stateEmergencyEnabled: Boolean = false,
    val stateEmergencyNumber: String = "",
    val stateEmergencyLabel: String = "",
    val callerCallbackNumber: String = "",
    val fiatCurrency: String = "USD",
    val appearance: String = "system",
)

@Composable
fun MainAppScaffold(
    selectedRole: String,
    onSwitchRole: (String) -> Unit,
    activeTab: String,
    onSelectTab: (String) -> Unit,
    snap: AppSnapshot,
    form: AppFormState,
    onFormChange: (AppFormState) -> Unit,
    rpcStored: Boolean,
    onSaveRpc: (String) -> Unit,
    needsBatteryExemption: Boolean,
    onRequestBatteryExemption: () -> Unit,
    needsPreciseLocation: Boolean,
    onOpenLocationSettings: () -> Unit,
    isDarkTheme: Boolean,
    onToggleQuickTheme: () -> Unit,
    mapCenter: Pair<Double, Double>?,
    onLocate: () -> Unit,
    phonePubkeyHex: String,
    phonePaired: Boolean,
    onOpenPairing: () -> Unit,
    onCopyPhonePubkey: () -> Unit,
    onDownloadRegionMap: (regionId: String, regionName: String, url: String, sha256: String) -> Unit,
    onDeleteOfflineMap: (String?) -> Unit,
    onStartCaller: () -> Unit,
    pendingCountdown: Pair<String, Long>?,
    onFingerprintSos: () -> Unit,
    onBeginSos: (triggerKind: String, touchToFireMs: Long) -> Unit,
    onCancelSosCountdown: (triggerKind: String) -> Unit,
    onRaiseAlert: (triggerKind: String, touchToFireMs: Long) -> Unit,
    onGestureAbandoned: (triggerKind: String) -> Unit,
    onSendCallerUpdate: (kind: String, body: String) -> Unit,
    onPickEmergencyContact: () -> Unit,
    onCallStateEmergency: () -> Unit,
    onStopRecording: () -> Unit,
    onStopRole: () -> Unit,
    onToggleDuty: (Boolean) -> Unit,
    onAcceptAlert: (AlertPrompt) -> Unit,
    onDeclineAlert: (AlertPrompt) -> Unit,
    navAppLabel: String,
    navPrivacyAck: Boolean,
    onConfirmNavPrivacy: () -> Unit,
    onOpenMaps: (Double, Double) -> Unit,
    onReleaseSeat: (String) -> Unit,
    onSubmitVote: (String, List<String>, Boolean, Boolean) -> Unit,
    onSilenceAlarm: () -> Unit,
    onOpenPermissions: () -> Unit,
    onScanQr: () -> Unit,
    onPasteConfig: () -> Unit,
    onCopyReport: () -> Unit,
    onRunOnboardingAgain: () -> Unit,
    onOpenSignerMode: () -> Unit,
) {
    if (pendingCountdown != null) {
        val (kind, ms) = pendingCountdown
        CallerSendingOverlay(
            onSendNow = { onRaiseAlert(kind, ms) },
            onCancel = { onCancelSosCountdown(kind) },
        )
        return
    }

    val activeLoc = snap.location
    // Auto-jump to the Emergency tab when a new case's verified location or ballot opens in Responder mode.
    LaunchedEffect(activeLoc?.caseId) {
        if (activeLoc != null && selectedRole == "responder") {
            onSelectTab("emergency")
        }
    }
    LaunchedEffect(snap.ballotDue?.caseId) {
        if (snap.ballotDue != null && selectedRole == "responder") {
            onSelectTab("emergency")
        }
    }

    var alarmPulseActive by remember(snap.alert?.caseId) { mutableStateOf(snap.alert != null) }
    val silenceAll: () -> Unit = {
        if (alarmPulseActive) alarmPulseActive = false
        onSilenceAlarm()
    }
    LaunchedEffect(snap.alert?.caseId) {
        val a = snap.alert
        if (a == null) {
            alarmPulseActive = false
            onSilenceAlarm()
        } else if (a.windowSecs > 0L) {
            val remMs = ((a.receivedAtMs + a.windowSecs * 1000L) - System.currentTimeMillis()).coerceAtLeast(0L)
            delay(remMs)
            alarmPulseActive = false
            onSilenceAlarm()
        }
    }

    val hasActiveEmergency = activeLoc != null || snap.alert != null || snap.ballotDue != null
    val hasConnectActivity = snap.sceneMessages.isNotEmpty() || snap.sceneStills.isNotEmpty() ||
        snap.sceneVoices.isNotEmpty() || snap.sceneCallbackNumber != null ||
        snap.coordMessages.isNotEmpty() || snap.callerUpdates.isNotEmpty()

    Box(
        modifier = Modifier
            .fillMaxSize()
            .pointerInput(snap.alert?.caseId) {
                if (snap.alert != null) {
                    awaitEachGesture {
                        awaitFirstDown(requireUnconsumed = false, pass = PointerEventPass.Initial)
                        silenceAll()
                    }
                }
            },
    ) {
    Scaffold(
        containerColor = BitaidBg,
        bottomBar = {
            BitaidBottomBar(
                selectedRole = selectedRole,
                activeTab = activeTab,
                hasActiveEmergency = hasActiveEmergency,
                hasConnectActivity = hasConnectActivity,
                onSelectTab = onSelectTab,
            )
        },
    ) { innerPadding ->
        if (activeTab == "emergency" && activeLoc != null) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
            ) {
                EnRouteTakeoverScreen(
                    snap = snap,
                    location = activeLoc,
                    responderPos = mapCenter,
                    navAppLabel = navAppLabel,
                    navPrivacyAck = navPrivacyAck,
                    onConfirmNavPrivacy = onConfirmNavPrivacy,
                    onNavigate = onOpenMaps,
                    onReleaseSeat = onReleaseSeat,
                    onSubmitVote = onSubmitVote,
                    onMinimizeToStatus = { onSelectTab("responder") },
                )
            }
        } else {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 14.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            StatusHeaderBar(
                snap = snap,
                isCallerMode = selectedRole == "caller",
                isDarkTheme = isDarkTheme,
                isSettingsOpen = activeTab == "settings",
                onToggleQuickTheme = onToggleQuickTheme,
                onOpenSettings = {
                    if (activeTab == "settings") {
                        onSelectTab(selectedRole)
                    } else {
                        onSelectTab("settings")
                    }
                },
            )

            // #1 priority on Home: clickable Staked Bond / Escrow Deposit bar right below brand header
            if (activeTab == "responder" || activeTab == "caller") {
                val ctx = LocalContext.current
                val reclaimAddr = remember(activeTab) {
                    try {
                        com.bitaid.app.PayoutAddressQueue(com.bitaid.app.KeystoreSecretStore(ctx)).peekNextForReclaim()
                    } catch (_: Exception) {
                        null
                    }
                }
                StakedBondTopBar(
                    snap = snap,
                    isCallerMode = selectedRole == "caller",
                    callerDepositSats = form.callerDeposit,
                    reclaimDestAddress = reclaimAddr,
                    onOpenFundingSettings = { onSelectTab("settings") },
                )
            }

            // Quick return banner if responder is on another tab while a case is active
            if (activeLoc != null && selectedRole == "responder") {
                Button(
                    onClick = { onSelectTab("emergency") },
                    modifier = Modifier.fillMaxWidth().height(50.dp),
                    shape = RoundedCornerShape(14.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = BitaidOrange, contentColor = Color(0xFF19191C)),
                ) {
                    Text(
                        text = if (snap.ballotDue != null) "Active case: your vote is due" else "Return to active case",
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Bold,
                    )
                }
            }

            if (needsPreciseLocation) {
                Surface(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .clickable(onClick = onOpenLocationSettings),
                    shape = RoundedCornerShape(14.dp),
                    color = if (isDarkTheme) Color(0xFF3A2910) else Color(0xFFFFF3E0),
                    border = BorderStroke(1.5.dp, BitaidOrange),
                ) {
                    Text(
                        text = "Precise location is off: tap to allow it",
                        color = BitaidDark,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                    )
                }
            }

            // Vendor-specific background-kill checklist (Xiaomi/MIUI, Samsung, Huawei, Oppo).
            // Shows a red item on Home until acknowledged so background Tor/alert links aren't killed.
            VendorBackgroundWarningBanner()

            if (!phonePaired && form.peer.isNotBlank() && form.coreKey.isNotBlank()) {
                Surface(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(14.dp))
                        .clickable(onClick = onOpenPairing),
                    shape = RoundedCornerShape(14.dp),
                    color = if (isDarkTheme) Color(0xFF3A2910) else Color(0xFFFFF3E0),
                    border = BorderStroke(1.5.dp, BitaidOrange),
                ) {
                    Text(
                        text = "Not paired: slower until you pair — tap to register this phone",
                        color = BitaidDark,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                    )
                }
            }

            if (!snap.warning.isNullOrBlank()) {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                    color = BitaidRed,
                ) {
                    Text(
                        text = "Signing is off: your home node gave a wrong answer.\n${snap.warning}",
                        color = Color.White,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        modifier = Modifier.padding(14.dp),
                    )
                }
            }

            when (activeTab) {
                "caller" -> CallerTabBody(
                    snap = snap,
                    form = form,
                    onChangeOffer = { d, b, r ->
                        onFormChange(form.copy(callerDeposit = d, callerBounty = b, callerReward = r))
                    },
                    onChangeIntervenerPct = { pct ->
                        onFormChange(form.copy(callerIntervenerPct = pct))
                    },
                    onChangeCapturePct = { pct ->
                        onFormChange(form.copy(callerCapturePct = pct.coerceIn(0, 50)))
                    },
                    onStartCaller = onStartCaller,
                    onFingerprintSos = onFingerprintSos,
                    onGestureTriggered = onBeginSos,
                    onGestureAbandoned = onGestureAbandoned,
                    onSendUpdate = onSendCallerUpdate,
                    onCallStateEmergency = onCallStateEmergency,
                    onStopRecording = onStopRecording,
                    onCancel = onStopRole,
                )
                "responder" -> ResponderHomeBody(
                    snap = snap,
                    form = form,
                    mapCenter = mapCenter,
                    onLocate = onLocate,
                    onDownloadRegionMap = onDownloadRegionMap,
                    needsBatteryExemption = needsBatteryExemption,
                    onRequestBatteryExemption = onRequestBatteryExemption,
                    onToggleDuty = onToggleDuty,
                    onChangeReachM = { m ->
                        val curMax = form.maxDistanceM.trim().toLongOrNull() ?: 1000L
                        val clampedMax = if (curMax > m) m.toString() else form.maxDistanceM
                        onFormChange(form.copy(reachM = m.toString(), maxDistanceM = clampedMax))
                    },
                    onOpenAutoSettings = { onSelectTab("settings") },
                    onAcceptAlert = onAcceptAlert,
                    onDeclineAlert = onDeclineAlert,
                    onOpenMaps = onOpenMaps,
                    onSubmitVote = onSubmitVote,
                )
                "protocol" -> ProtocolScreenBody(isCallerMode = selectedRole == "caller")
                "connect" -> ConnectScreenBody(
                    snap = snap,
                    myPubkeyHex = phonePubkeyHex,
                    onGoToEmergency = { onSelectTab("emergency") },
                )
                "emergency" -> EmergencyEmptyOrAlertBody(
                    snap = snap,
                    onAcceptAlert = onAcceptAlert,
                    onDeclineAlert = onDeclineAlert,
                    onSubmitVote = onSubmitVote,
                    onGoHome = { onSelectTab("responder") },
                )
                else -> SettingsTabBody(
                    selectedRole = selectedRole,
                    onSwitchRole = onSwitchRole,
                    snap = snap,
                    form = form,
                    onFormChange = onFormChange,
                    rpcStored = rpcStored,
                    onSaveRpc = onSaveRpc,
                    phonePubkeyHex = phonePubkeyHex,
                    onCopyPhonePubkey = onCopyPhonePubkey,
                    onDownloadRegionMap = onDownloadRegionMap,
                    onDeleteOfflineMap = onDeleteOfflineMap,
                    onPickEmergencyContact = onPickEmergencyContact,
                    onOpenPermissions = onOpenPermissions,
                    onScanQr = onScanQr,
                    onPasteConfig = onPasteConfig,
                    onCopyReport = onCopyReport,
                    onRunOnboardingAgain = onRunOnboardingAgain,
                    onOpenSignerMode = onOpenSignerMode,
                )
            }
        }
        }
    }
    if (alarmPulseActive && snap.alert != null) {
        EmergencyAlarmPulseTopOverlay(
            modifier = Modifier
                .fillMaxWidth()
                .height(170.dp)
                .align(Alignment.TopCenter),
        )
    }
    }
}

/**
 * Saturated orange gradient from the top fading downward, pulsing at ~1.5 Hz (well below the
 * 3 Hz WCAG 2.3.1 photosensitive-epilepsy cap), falling back to a steady orange band when the
 * system "Remove animations" setting (`ANIMATOR_DURATION_SCALE == 0`) is enabled.
 */
@Composable
private fun EmergencyAlarmPulseTopOverlay(modifier: Modifier = Modifier) {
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
    val alpha = if (animationsOff) {
        0.72f
    } else {
        val inf = rememberInfiniteTransition(label = "alarmOrangePulse")
        val a by inf.animateFloat(
            initialValue = 0.18f,
            targetValue = 0.85f,
            animationSpec = infiniteRepeatable(
                animation = tween(durationMillis = 333), // ~1.5 Hz full cycle (666 ms)
                repeatMode = RepeatMode.Reverse,
            ),
            label = "alarmAlpha",
        )
        a
    }
    Box(
        modifier = modifier.background(
            Brush.verticalGradient(
                colors = listOf(
                    BitaidOrange.copy(alpha = alpha),
                    BitaidOrange.copy(alpha = alpha * 0.45f),
                    Color.Transparent,
                ),
            ),
        ),
    )
}

@Composable
private fun BitaidBottomBar(
    selectedRole: String,
    activeTab: String,
    hasActiveEmergency: Boolean,
    hasConnectActivity: Boolean,
    onSelectTab: (String) -> Unit,
) {
    Surface(
        color = BitaidCard,
        tonalElevation = 0.dp,
        shadowElevation = 4.dp,
    ) {
        Column {
            HorizontalDivider(color = BitaidBorder, thickness = 1.dp)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 8.dp),
                horizontalArrangement = Arrangement.SpaceEvenly,
            ) {
                if (selectedRole == "caller") {
                    BottomTabItem(
                        label = "Ask for help",
                        selected = activeTab == "caller",
                        icon = { selected ->
                            BitaidCallerIcon(
                                size = 24.dp,
                                handsetColor = if (selected) BitaidDark else BitaidMuted,
                                accentColor = if (selected) BitaidOrange else BitaidMuted,
                            )
                        },
                        onClick = { onSelectTab("caller") },
                    )
                    BottomTabItem(
                        label = "Protocol",
                        selected = activeTab == "protocol",
                        icon = { selected ->
                            ProtocolTabIcon(
                                size = 24.dp,
                                color = if (selected) BitaidOrange else BitaidMuted,
                            )
                        },
                        onClick = { onSelectTab("protocol") },
                    )
                    BottomTabItem(
                        label = "Settings",
                        selected = activeTab == "settings",
                        icon = { selected ->
                            Icon(
                                imageVector = Icons.Outlined.Settings,
                                contentDescription = "Settings",
                                tint = if (selected) BitaidDark else BitaidMuted,
                                modifier = Modifier.size(24.dp),
                            )
                        },
                        onClick = { onSelectTab("settings") },
                    )
                } else {
                    // Responder bottom bar: Home · Protocol · Connect · Emergency · Settings
                    val connectAvailable = hasActiveEmergency || hasConnectActivity
                    BottomTabItem(
                        label = "Home",
                        selected = activeTab == "responder",
                        icon = { selected ->
                            BitaidShieldIcon(
                                size = 22.dp,
                                shieldColor = if (selected) BitaidOrange else BitaidMuted,
                            )
                        },
                        onClick = { onSelectTab("responder") },
                    )
                    BottomTabItem(
                        label = "Protocol",
                        selected = activeTab == "protocol",
                        icon = { selected ->
                            ProtocolTabIcon(
                                size = 22.dp,
                                color = if (selected) BitaidOrange else BitaidMuted,
                            )
                        },
                        onClick = { onSelectTab("protocol") },
                    )
                    BottomTabItem(
                        label = "Connect",
                        selected = activeTab == "connect",
                        available = connectAvailable,
                        badge = hasConnectActivity,
                        icon = { selected ->
                            ConnectTabIcon(
                                size = 22.dp,
                                color = when {
                                    !connectAvailable -> BitaidMuted.copy(alpha = 0.45f)
                                    selected || hasConnectActivity -> BitaidOrange
                                    else -> BitaidMuted
                                },
                            )
                        },
                        onClick = { onSelectTab("connect") },
                    )
                    BottomTabItem(
                        label = "Emergency",
                        selected = activeTab == "emergency",
                        available = hasActiveEmergency,
                        badge = hasActiveEmergency,
                        badgeColor = BitaidRed,
                        icon = { selected ->
                            EmergencyTabIcon(
                                size = 22.dp,
                                color = when {
                                    hasActiveEmergency -> BitaidRed
                                    !hasActiveEmergency -> BitaidMuted.copy(alpha = 0.45f)
                                    selected -> BitaidOrange
                                    else -> BitaidMuted
                                },
                            )
                        },
                        onClick = { onSelectTab("emergency") },
                    )
                    BottomTabItem(
                        label = "Settings",
                        selected = activeTab == "settings",
                        icon = { selected ->
                            Icon(
                                imageVector = Icons.Outlined.Settings,
                                contentDescription = "Settings",
                                tint = if (selected) BitaidOrange else BitaidMuted,
                                modifier = Modifier.size(22.dp),
                            )
                        },
                        onClick = { onSelectTab("settings") },
                    )
                }
            }
        }
    }
}

@Composable
private fun BottomTabItem(
    label: String,
    selected: Boolean,
    available: Boolean = true,
    badge: Boolean = false,
    badgeColor: Color = BitaidOrange,
    icon: @Composable (Boolean) -> Unit,
    onClick: () -> Unit,
) {
    Column(
        modifier = Modifier
            .clip(RoundedCornerShape(10.dp))
            .clickable(onClick = onClick)
            .padding(horizontal = 6.dp, vertical = 4.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(3.dp),
    ) {
        Box {
            icon(selected)
            if (badge) {
                Box(
                    modifier = Modifier
                        .size(9.dp)
                        .align(Alignment.TopEnd)
                        .clip(CircleShape)
                        .background(badgeColor),
                )
            }
        }
        Text(
            text = label,
            fontSize = 10.sp,
            fontWeight = if (selected && available) FontWeight.Bold else FontWeight.Medium,
            color = when {
                !available -> BitaidMuted.copy(alpha = 0.50f)
                selected -> BitaidDark
                else -> BitaidMuted
            },
            maxLines = 1,
        )
    }
}

@Composable
private fun StatusHeaderBar(
    snap: AppSnapshot,
    isCallerMode: Boolean,
    isDarkTheme: Boolean,
    isSettingsOpen: Boolean,
    onToggleQuickTheme: () -> Unit,
    onOpenSettings: () -> Unit,
) {
    val isLiveStatus = snap.status == ServiceStatus.ON_DUTY ||
        snap.status == ServiceStatus.ACTIVE_CASE ||
        snap.status == ServiceStatus.CALLER_READY
    val isLive = isLiveStatus && snap.homeNodeLive
    val isConnecting = snap.status == ServiceStatus.CONNECTING ||
        snap.status == ServiceStatus.BOOTSTRAPPING_TOR ||
        (isLiveStatus && !snap.homeNodeLive)
    val isFault = snap.status == ServiceStatus.FAULT

    val label = when {
        isLiveStatus && !snap.homeNodeLive -> "Reconnecting…"
        snap.status == ServiceStatus.OFF_DUTY -> if (isCallerMode) "Offline" else "Off duty"
        snap.status == ServiceStatus.BOOTSTRAPPING_TOR -> "Tor…"
        snap.status == ServiceStatus.CONNECTING -> "Connecting…"
        snap.status == ServiceStatus.ON_DUTY -> "Connected"
        snap.status == ServiceStatus.CALLER_READY -> "Connected"
        snap.status == ServiceStatus.ACTIVE_CASE -> if (isCallerMode) "Alert live" else "In case"
        else -> "Attention"
    }
    val dotColor = when {
        isLive -> BitaidStatusGreen
        isConnecting -> BitaidOrange
        isFault -> BitaidRed
        else -> BitaidMuted
    }
    val pillBg = when {
        isLive -> BitaidStatusGreen.copy(alpha = if (isDarkTheme) 0.22f else 0.16f)
        isConnecting -> BitaidOrange.copy(alpha = 0.16f)
        isFault -> BitaidRed.copy(alpha = 0.16f)
        else -> BitaidCard
    }
    val pillBorder = when {
        isLive -> BitaidStatusGreen
        isConnecting -> BitaidOrange
        isFault -> BitaidRed
        else -> BitaidBorder
    }

    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        BitaidLogoLockup(markSize = 24.dp, fontSizeSp = 21f)
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            // High-visibility status pill with glowing green light when connected
            Surface(
                shape = RoundedCornerShape(99.dp),
                color = pillBg,
                border = BorderStroke(if (isLive || isFault) 1.5.dp else 1.dp, pillBorder),
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 11.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(7.dp),
                ) {
                    Box(
                        modifier = Modifier
                            .size(14.dp)
                            .clip(CircleShape)
                            .background(dotColor.copy(alpha = if (isLive) 0.35f else 0.18f)),
                        contentAlignment = Alignment.Center,
                    ) {
                        Box(
                            modifier = Modifier
                                .size(9.dp)
                                .clip(CircleShape)
                                .background(dotColor),
                        )
                    }
                    Text(
                        text = label,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Bold,
                        color = BitaidDark,
                    )
                }
            }
            // Quick light/dark toggle
            Surface(
                modifier = Modifier
                    .clip(CircleShape)
                    .clickable(onClick = onToggleQuickTheme),
                shape = CircleShape,
                color = BitaidCard,
                border = BorderStroke(1.dp, BitaidBorder),
            ) {
                Box(
                    modifier = Modifier.size(34.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = if (isDarkTheme) "☀" else "☾",
                        fontSize = 15.sp,
                        color = BitaidDark,
                    )
                }
            }
            // Top-right Settings button (keeps role switch & config 1 tap away without crowding bottom bar)
            Surface(
                modifier = Modifier
                    .clip(CircleShape)
                    .clickable(onClick = onOpenSettings),
                shape = CircleShape,
                color = if (isSettingsOpen) BitaidOrange.copy(alpha = 0.18f) else BitaidCard,
                border = BorderStroke(if (isSettingsOpen) 1.5.dp else 1.dp, if (isSettingsOpen) BitaidOrange else BitaidBorder),
            ) {
                Box(
                    modifier = Modifier.size(34.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(
                        imageVector = Icons.Outlined.Settings,
                        contentDescription = "Settings",
                        tint = if (isSettingsOpen) BitaidOrange else BitaidDark,
                        modifier = Modifier.size(19.dp),
                    )
                }
            }
        }
    }
    if ((snap.status == ServiceStatus.CONNECTING || snap.status == ServiceStatus.BOOTSTRAPPING_TOR) &&
        snap.lastProgress.isNotBlank()
    ) {
        Text(snap.lastProgress, fontSize = 12.sp, color = BitaidMuted, fontFamily = FontFamily.Monospace)
    }
}

@Composable
private fun EmergencyEmptyOrAlertBody(
    snap: AppSnapshot,
    onAcceptAlert: (AlertPrompt) -> Unit,
    onDeclineAlert: (AlertPrompt) -> Unit,
    onSubmitVote: (String, List<String>, Boolean, Boolean) -> Unit,
    onGoHome: () -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        snap.alert?.let { a ->
            IncomingAlertCard(
                alert = a,
                fiatQuote = snap.fiatQuote,
                onGo = { onAcceptAlert(a) },
                onPass = { onDeclineAlert(a) },
            )
        }
        snap.ballotDue?.let { bp ->
            BallotDueCard(prompt = bp, onSubmitVote = onSubmitVote)
        }
        if (snap.alert == null && snap.ballotDue == null) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(18.dp),
                color = BitaidCard,
                border = BorderStroke(1.dp, BitaidBorder),
            ) {
                Column(
                    modifier = Modifier.padding(20.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text("No active emergency", fontSize = 18.sp, fontWeight = FontWeight.Bold, color = BitaidDark)
                    Text(
                        "When you accept an alert, this tab opens your live map, turn-by-turn navigation, caller triage updates, and voting screen.",
                        fontSize = 13.sp,
                        lineHeight = 19.sp,
                        color = BitaidMuted,
                    )
                    OutlinedButton(
                        onClick = onGoHome,
                        shape = RoundedCornerShape(12.dp),
                        border = BorderStroke(1.5.dp, BitaidOrange),
                    ) {
                        Text("Back to Responder Home", color = BitaidDark, fontWeight = FontWeight.SemiBold)
                    }
                }
            }
        }
    }
}

@Composable
private fun CallerTabBody(
    snap: AppSnapshot,
    form: AppFormState,
    onChangeOffer: (Long, Long, Long) -> Unit,
    onChangeIntervenerPct: (Int) -> Unit,
    onChangeCapturePct: (Int) -> Unit,
    onStartCaller: () -> Unit,
    onFingerprintSos: () -> Unit,
    onGestureTriggered: (String, Long) -> Unit,
    onGestureAbandoned: (String) -> Unit,
    onSendUpdate: (String, String) -> Unit,
    onCallStateEmergency: () -> Unit,
    onStopRecording: () -> Unit,
    onCancel: () -> Unit,
) {
    // (never after the duress PIN: whoever forced it would learn that the phone still records)
    if (snap.recording.active && !snap.recording.test && snap.callerActiveCase == null && !snap.callerSending && !snap.duressEntered) {
        KeptRecordingCard(snap.keptRecordingNote, form.normalPin, form.duressPin, onStopRecording)
    }
    when {
        snap.status == ServiceStatus.ACTIVE_CASE && snap.callerActiveCase != null -> {
            CallerActiveBody(
                snap = snap,
                normalPin = form.normalPin,
                duressPin = form.duressPin,
                stateEmergencyNumber = if (form.stateEmergencyEnabled) form.stateEmergencyNumber else "",
                stateEmergencyLabel = form.stateEmergencyLabel,
                callerCallbackNumber = form.callerCallbackNumber,
                onCallStateEmergency = onCallStateEmergency,
                onStopRecording = onStopRecording,
                onSendUpdate = onSendUpdate,
                onRealCancel = onCancel,
            )
        }
        snap.status == ServiceStatus.CALLER_READY && snap.callerSending -> {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(18.dp),
                color = BitaidCard,
                border = BorderStroke(1.5.dp, BitaidRed),
            ) {
                Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Sending your alert…", fontSize = 20.sp, fontWeight = FontWeight.Bold, color = BitaidRed)
                    Text(
                        "Your SOS was received. Getting your location and sending it to responders nearby; " +
                            "you don't need to press again.",
                        fontSize = 14.sp,
                        color = BitaidMuted,
                    )
                    Text(snap.statusDetail, fontSize = 12.sp, color = BitaidMuted)
                }
            }
        }
        snap.status == ServiceStatus.CALLER_READY && !snap.homeNodeLive -> {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(18.dp),
                color = BitaidOrange.copy(alpha = 0.14f),
                border = BorderStroke(1.5.dp, BitaidOrange),
            ) {
                Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Home node unreachable — SOS will be delayed", fontSize = 17.sp, fontWeight = FontWeight.Bold, color = BitaidDark)
                    Text(
                        "Your phone lost contact with your home node over Tor. SOS will be ready again as soon as the link returns.",
                        fontSize = 13.sp,
                        color = BitaidMuted,
                    )
                    OutlinedButton(onClick = onCancel, shape = RoundedCornerShape(12.dp)) {
                        Text("Stop session", color = BitaidDark)
                    }
                }
            }
        }
        snap.status == ServiceStatus.CALLER_READY -> {
            CallerHomeReadyBody(
                totalOfferSats = form.callerDeposit + form.callerBounty + form.callerReward,
                fiatQuote = snap.fiatQuote,
                fallbackMode = form.sosFallback,
                onFingerprintSos = onFingerprintSos,
                onGestureTriggered = onGestureTriggered,
                onGestureAbandoned = onGestureAbandoned,
                onCancelSession = onCancel,
            )
        }
        snap.status == ServiceStatus.CONNECTING || snap.status == ServiceStatus.BOOTSTRAPPING_TOR -> {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(18.dp),
                color = BitaidCard,
                border = BorderStroke(1.dp, BitaidBorder),
            ) {
                Column(modifier = Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text("Preparing your escrows...", fontSize = 18.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                    val waitLine = snap.callerWaitingNote.ifBlank { snap.lastProgress }
                    Text(
                        if (waitLine.isNotBlank()) {
                            waitLine
                        } else {
                            "Connecting to your home node over Tor and confirming the offer on the network."
                        },
                        fontSize = 14.sp,
                        color = BitaidMuted,
                    )
                    OutlinedButton(onClick = onCancel, shape = RoundedCornerShape(12.dp)) {
                        Text("Cancel", color = BitaidDark)
                    }
                }
            }
        }
        else -> Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            if (form.callerSeatClass.isNotBlank()) {
                SeatBarDelayBanner(form.callerSeatClass)
            }
            CallerSetupCard(
                deposit = form.callerDeposit,
                bounty = form.callerBounty,
                reward = form.callerReward,
                intervenerPct = form.callerIntervenerPct,
                capturePct = form.callerCapturePct,
                fiatQuote = snap.fiatQuote,
                onChangeAmounts = onChangeOffer,
                onChangeIntervenerPct = onChangeIntervenerPct,
                onChangeCapturePct = onChangeCapturePct,
                onFundEscrows = onStartCaller,
            )
        }
    }
}

@Composable
internal fun IncomingAlertCard(
    alert: AlertPrompt,
    fiatQuote: FiatQuote?,
    onGo: () -> Unit,
    onPass: () -> Unit,
) {
    var tick by remember(alert.caseId) { mutableIntStateOf(0) }
    var showDetails by remember(alert.caseId) { mutableStateOf(false) }
    var confirmPass by remember(alert.caseId) { mutableStateOf(false) }
    LaunchedEffect(alert.caseId, alert.receivedAtMs) {
        while (true) {
            delay(1000L)
            tick++
        }
    }
    val elapsed = if (tick >= 0) {
        ((System.currentTimeMillis() - alert.receivedAtMs).coerceAtLeast(0L)) / 1000L
    } else {
        0L
    }
    val left = (alert.windowSecs - elapsed).coerceAtLeast(0L)
    val clock = "%d:%02d".format(left / 60L, left % 60L)
    val distLabel = alert.distanceM?.let { d ->
        if (d >= 1000) "%.1f km".format(d / 1000.0) else "$d m"
    } ?: "Nearby"

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(20.dp),
        color = BitaidCard,
        border = BorderStroke(2.dp, BitaidOrange),
    ) {
        Column {
            // Dark urgent header (`design/ResponderAlert.dc.html`) — stays dark in both themes
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(BitaidAlwaysDark)
                    .padding(horizontal = 18.dp, vertical = 14.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column {
                    Text("● Emergency nearby", color = BitaidOrange, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                    Text(distLabel, color = Color.White, fontSize = 30.sp, fontWeight = FontWeight.Bold)
                }
                Column(horizontalAlignment = Alignment.End) {
                    Text("Join within", color = Color(0xFFCFCCC4), fontSize = 12.sp)
                    Text(if (alert.windowSecs > 0) clock else "Open", color = Color.White, fontSize = 22.sp, fontWeight = FontWeight.Bold)
                }
            }

            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                if (alert.myLat != null && alert.myLon != null && alert.targetLat != null && alert.targetLon != null) {
                    SchematicMapCanvas(
                        myLat = alert.myLat,
                        myLon = alert.myLon,
                        targetLat = alert.targetLat,
                        targetLon = alert.targetLon,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(140.dp)
                            .clip(RoundedCornerShape(14.dp))
                            .background(BitaidBg),
                    )
                }

                if (alert.distanceM != null) {
                    val roadM = alert.distanceM * 1.3
                    val walkMin = kotlin.math.ceil(roadM / 83.33).toInt().coerceAtLeast(1)
                    val driveMin = kotlin.math.ceil(roadM / 416.67).toInt().coerceAtLeast(1)
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                        EtaPill("Walk", "$walkMin min", Modifier.weight(1f))
                        EtaPill("By car", "$driveMin min", Modifier.weight(1f))
                    }
                    if ((alert.positionAgeSecs ?: 0L) >= 120L) {
                        val mins = (alert.positionAgeSecs ?: 0L) / 60L
                        Text("Measured from where you were $mins min ago", fontSize = 12.sp, color = BitaidMuted)
                    }
                }

                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                    color = BitaidBg,
                ) {
                    PaymentPacketRows(
                        deposit = alert.deposit,
                        bounty = alert.bounty,
                        reward = alert.reward,
                        intervenerPct = alert.intervenerPct,
                        fiatQuote = fiatQuote,
                        modifier = Modifier.padding(12.dp),
                    )
                }

                if (showDetails) {
                    Text(
                        "Case ${alert.caseId.take(8)} · Cell ${alert.cell}",
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace,
                        color = BitaidMuted,
                    )
                }

                // Accept is one tap; Pass asks again, so a slipped finger cannot drop a case. Colour,
                // icon and word all say which is which.
                val acceptGreen = Color(0xFF2F8F4E)
                val passRed = Color(0xFFC8352A)
                if (!confirmPass) {
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                        OutlinedButton(
                            onClick = { confirmPass = true },
                            modifier = Modifier
                                .weight(1f)
                                .height(56.dp),
                            shape = RoundedCornerShape(14.dp),
                            border = BorderStroke(2.dp, passRed),
                        ) {
                            Text("✕  Pass", color = passRed, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
                        }
                        Button(
                            onClick = onGo,
                            modifier = Modifier
                                .weight(1.6f)
                                .height(56.dp),
                            shape = RoundedCornerShape(14.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = acceptGreen, contentColor = Color.White),
                        ) {
                            Text("✓  Accept", fontSize = 17.sp, fontWeight = FontWeight.Bold)
                        }
                    }
                } else {
                    Text("Pass on this alert?", fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                    Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                        Button(
                            onClick = { confirmPass = false },
                            modifier = Modifier
                                .weight(1.6f)
                                .height(56.dp),
                            shape = RoundedCornerShape(14.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = acceptGreen, contentColor = Color.White),
                        ) {
                            Text("Back to the alert", fontSize = 16.sp, fontWeight = FontWeight.Bold)
                        }
                        OutlinedButton(
                            onClick = onPass,
                            modifier = Modifier
                                .weight(1f)
                                .height(56.dp),
                            shape = RoundedCornerShape(14.dp),
                            border = BorderStroke(2.dp, passRed),
                        ) {
                            Text("✕  Yes, pass", color = passRed, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
                TextButton(onClick = { showDetails = !showDetails }, modifier = Modifier.align(Alignment.End)) {
                    Text(if (showDetails) "Hide details" else "Details", color = BitaidMuted, fontSize = 12.sp)
                }
            }
        }
    }
}

@Composable
private fun EtaPill(label: String, value: String, modifier: Modifier = Modifier) {
    Surface(
        modifier = modifier,
        shape = RoundedCornerShape(12.dp),
        color = BitaidBg,
    ) {
        Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp)) {
            Text(value, fontSize = 17.sp, fontWeight = FontWeight.Bold, color = BitaidDark)
            Text(label, fontSize = 12.sp, color = BitaidMuted)
        }
    }
}

@Composable
private fun OfferRow(label: String, value: String, fiat: FiatDisplay? = null) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.Top,
    ) {
        Text(label, fontSize = 13.sp, color = BitaidMuted)
        Column(horizontalAlignment = Alignment.End) {
            Text(value, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
            if (fiat != null) {
                Text(
                    text = fiat.text,
                    fontSize = 11.sp,
                    color = if (fiat.stale) BitaidMuted.copy(alpha = 0.65f) else BitaidMuted,
                )
            }
        }
    }
}

@Composable
private fun SchematicMapCanvas(
    myLat: Double,
    myLon: Double,
    targetLat: Double,
    targetLon: Double,
    modifier: Modifier = Modifier,
) {
    val ink = BitaidDark
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val pad = 28.dp.toPx()
        val cosLat = kotlin.math.cos(Math.toRadians((myLat + targetLat) * 0.5)).coerceAtLeast(1e-4)
        val dx = (targetLon - myLon) * cosLat
        val dy = -(targetLat - myLat)
        val spanX = kotlin.math.abs(dx).coerceAtLeast(1e-5)
        val spanY = kotlin.math.abs(dy).coerceAtLeast(1e-5)
        val scale = kotlin.math.min((w - 2 * pad) / spanX, (h - 2 * pad) / spanY)

        val cx = w * 0.5f
        val cy = h * 0.5f
        val p1 = Offset((cx - dx * 0.5 * scale).toFloat(), (cy - dy * 0.5 * scale).toFloat())
        val p2 = Offset((cx + dx * 0.5 * scale).toFloat(), (cy + dy * 0.5 * scale).toFloat())

        drawLine(
            color = ink,
            start = p1,
            end = p2,
            strokeWidth = 3.dp.toPx(),
            pathEffect = PathEffect.dashPathEffect(floatArrayOf(12f, 10f)),
        )
        drawCircle(color = BitaidOrange.copy(alpha = 0.25f), radius = 16.dp.toPx(), center = p2)
        drawCircle(color = BitaidOrange, radius = 7.dp.toPx(), center = p2)
        drawCircle(color = ink, radius = 7.dp.toPx(), center = p1)
    }
}

@Composable
internal fun BallotDueCard(
    prompt: BallotPrompt,
    onSubmitVote: (String, List<String>, Boolean, Boolean) -> Unit,
) {
    val ctx = LocalContext.current
    val prefs = remember(ctx) {
        ctx.getSharedPreferences("bitaid_incident_drafts", android.content.Context.MODE_PRIVATE)
    }
    var expanded by remember(prompt.caseId) { mutableStateOf(prompt.resolved) }
    LaunchedEffect(prompt.resolved) {
        if (prompt.resolved) expanded = true
    }

    var tick by remember(prompt.caseId) { mutableIntStateOf(0) }
    LaunchedEffect(prompt.caseId, prompt.receivedAtMs) {
        while (true) {
            delay(1000L)
            tick++
        }
    }
    val elapsed = if (tick >= 0) {
        ((System.currentTimeMillis() - prompt.receivedAtMs).coerceAtLeast(0L)) / 1000L
    } else {
        0L
    }
    val left = (prompt.remainingSecs - elapsed).coerceAtLeast(0L)
    val clock = when {
        left >= 3600L -> "${left / 3600L}h ${(left % 3600L) / 60L}m"
        left >= 60L -> "${left / 60L}m ${left % 60L}s"
        else -> "${left}s"
    }

    // Fact-isolated per-seat state (Spec §9, §11 C2.3, §11.5, §11.6 C2.4):
    // - Q1: Presence on scene (arrived: Boolean)
    // - Q2: Intervention tier ("KEY" | "CONTRIBUTING" | "NONE") — independent of Q3
    // - Q3: Documentation (documented: Boolean) — independent of Q2 (both can be true)
    // - Q4: Aid Test conduct scan ("NONE" | "PUNISHMENT" | "HUMILIATION" | "TORTURE" | "MURDER")
    // - Q5: Caller legitimacy (genuineEmergency: Boolean) — strictly separate from Q4
    // - Q6: Outcome (achieved: Boolean)
    val arrivedList = remember(prompt.caseId, prompt.seats) {
        val raw = prefs.getString("arrived_${prompt.caseId}", null)
        val parts = raw?.split(",")
        mutableStateListOf<Boolean>().apply {
            for (i in 0 until prompt.seats) {
                add(parts?.getOrNull(i)?.toBooleanStrictOrNull() ?: true)
            }
        }
    }
    val interventionTierList = remember(prompt.caseId, prompt.seats) {
        val raw = prefs.getString("intervention_tier_${prompt.caseId}", null)
        val parts = raw?.split(",")
        mutableStateListOf<String>().apply {
            for (i in 0 until prompt.seats) {
                val saved = parts?.getOrNull(i)
                add(
                    if (saved in listOf("KEY", "CONTRIBUTING", "NONE")) saved!!
                    else if (i == prompt.mySeat) "KEY" else "NONE",
                )
            }
        }
    }
    val documentedList = remember(prompt.caseId, prompt.seats) {
        val raw = prefs.getString("documented_${prompt.caseId}", null)
        val parts = raw?.split(",")
        mutableStateListOf<Boolean>().apply {
            for (i in 0 until prompt.seats) {
                add(parts?.getOrNull(i)?.toBooleanStrictOrNull() ?: (i != prompt.mySeat))
            }
        }
    }
    val conductScanList = remember(prompt.caseId, prompt.seats) {
        val raw = prefs.getString("conduct_scan_${prompt.caseId}", null)
        val parts = raw?.split(",")
        val valid = listOf(
            "NONE",
            "JUSTIFIABLE_HOMICIDE",
            "PUNISHMENT",
            "HUMILIATION",
            "TORTURE",
            "MANSLAUGHTER",
            "MURDER",
        )
        mutableStateListOf<String>().apply {
            for (i in 0 until prompt.seats) {
                val saved = parts?.getOrNull(i)
                add(if (saved in valid) saved!! else "NONE")
            }
        }
    }
    var actsNotes by remember(prompt.caseId) {
        mutableStateOf(prefs.getString("notes_${prompt.caseId}", "").orEmpty())
    }
    var achieved by remember(prompt.caseId) {
        mutableStateOf(prefs.getBoolean("achieved_${prompt.caseId}", true))
    }
    var genuineEmergency by remember(prompt.caseId) {
        mutableStateOf(!prefs.getBoolean("misuse_${prompt.caseId}", false))
    }

    // Step-by-step wizard state: prevents misclicks via 2-tap confirm (1st tap inspects technical
    // definition; 2nd tap on the same option confirms and advances) + Back navigation on every step.
    val stepKeys = buildList {
        for (i in 0 until prompt.seats) {
            add("s${i}_q1")
            if (arrivedList.getOrNull(i) == true) {
                add("s${i}_q2")
                add("s${i}_q3")
                add("s${i}_q4")
            }
        }
        add("q5")
        add("q6")
        add("review")
    }
    var stepIndex by remember(prompt.caseId) { mutableIntStateOf(0) }
    val safeIndex = stepIndex.coerceIn(0, (stepKeys.size - 1).coerceAtLeast(0))
    val currentStep = stepKeys[safeIndex]
    var pendingChoice by remember(prompt.caseId, currentStep) { mutableStateOf<String?>(null) }

    fun derivedClassFor(seatIdx: Int): String {
        val arrived = arrivedList.getOrNull(seatIdx) ?: false
        if (!arrived) return "N"
        val tier = interventionTierList.getOrNull(seatIdx) ?: "NONE"
        val documented = documentedList.getOrNull(seatIdx) ?: false
        return when {
            tier == "KEY" || tier == "CONTRIBUTING" -> "I"
            documented -> "D"
            else -> "P" // Present on scene (Q1), no credited act (Q2/Q3): no pay, never no-show (§11.5)
        }
    }

    fun isConductMisconduct(code: String): Boolean =
        code != "NONE" && code != "JUSTIFIABLE_HOMICIDE"

    fun conductLabel(code: String): String = when (code) {
        "JUSTIFIABLE_HOMICIDE" -> "Justifiable homicide (within aid bounds)"
        "PUNISHMENT" -> "Punishment / Revenge"
        "HUMILIATION" -> "Humiliation"
        "TORTURE" -> "Torture / Coerced info"
        "MANSLAUGHTER" -> "Manslaughter"
        "MURDER" -> "Murder / Abuse of subdued"
        else -> "Within aid bounds"
    }

    fun derivedLabelFor(seatIdx: Int): String {
        val arrived = arrivedList.getOrNull(seatIdx) ?: false
        if (!arrived) return "Absent (N) — not on scene, no share"
        val tier = interventionTierList.getOrNull(seatIdx) ?: "NONE"
        val documented = documentedList.getOrNull(seatIdx) ?: false
        val base = when {
            tier == "KEY" && documented -> "Key intervention + Documented → Intervener (I)"
            tier == "CONTRIBUTING" && documented -> "Contributing intervention + Documented → Intervener (I)"
            tier == "KEY" -> "Key intervention → Intervener (I)"
            tier == "CONTRIBUTING" -> "Contributing intervention → Intervener (I)"
            documented -> "Documenter (D) — documentation share"
            else -> "Present only (P) — on scene, no pay & no penalty"
        }
        val conduct = conductScanList.getOrNull(seatIdx) ?: "NONE"
        return when {
            isConductMisconduct(conduct) -> "$base · FLAG: ${conductLabel(conduct)}"
            conduct == "JUSTIFIABLE_HOMICIDE" -> "$base · ${conductLabel(conduct)}"
            else -> base
        }
    }

    fun saveDraft() {
        prefs.edit()
            .putString("arrived_${prompt.caseId}", arrivedList.joinToString(","))
            .putString("intervention_tier_${prompt.caseId}", interventionTierList.joinToString(","))
            .putString("documented_${prompt.caseId}", documentedList.joinToString(","))
            .putString("conduct_scan_${prompt.caseId}", conductScanList.joinToString(","))
            .putString("notes_${prompt.caseId}", actsNotes)
            .putBoolean("achieved_${prompt.caseId}", achieved)
            .putBoolean("misuse_${prompt.caseId}", !genuineEmergency)
            .apply()
    }

    fun advanceStep() {
        pendingChoice = null
        stepIndex = (safeIndex + 1).coerceAtMost(stepKeys.lastIndex)
    }

    fun goBackStep() {
        pendingChoice = null
        stepIndex = (safeIndex - 1).coerceAtLeast(0)
    }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(18.dp),
        color = BitaidCard,
        border = BorderStroke(if (prompt.resolved) 2.dp else 1.5.dp, if (prompt.resolved) BitaidOrange else BitaidBorder),
    ) {
        Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { expanded = !expanded },
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = if (prompt.resolved) "Incident report — ready to submit" else "Incident report (draft)",
                        fontSize = 17.sp,
                        fontWeight = FontWeight.Bold,
                        color = BitaidDark,
                    )
                    Text(
                        text = if (prompt.resolved) {
                            if (left > 0L) "Case resolved — ~$clock left (${prompt.remainingBlocks} block(s))"
                            else "Waiting for chain cutoff block"
                        } else {
                            "Editable local draft — tap once for definition, tap again to confirm"
                        },
                        fontSize = 12.sp,
                        fontWeight = if (prompt.resolved) FontWeight.SemiBold else FontWeight.Normal,
                        color = if (prompt.resolved) BitaidRed else BitaidMuted,
                    )
                }
                Text(
                    text = if (expanded) "Hide" else "Open",
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = BitaidOrange,
                )
            }

            if (expanded) {
                // Step progress + Back return control
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    if (safeIndex > 0) {
                        TextButton(onClick = { goBackStep() }) {
                            Text("‹ Back", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = BitaidOrange)
                        }
                    } else {
                        Spacer(Modifier.height(1.dp))
                    }
                    Text(
                        text = if (currentStep == "review") "Review & Submit (${safeIndex + 1}/${stepKeys.size})"
                        else "Step ${safeIndex + 1} of ${stepKeys.size}",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = BitaidMuted,
                    )
                }

                when {
                    currentStep.endsWith("_q1") -> {
                        val seatIdx = currentStep.removePrefix("s").substringBefore("_").toInt()
                        val seatTitle = if (seatIdx == prompt.mySeat) "Seat ${seatIdx + 1} (you)" else "Seat ${seatIdx + 1}"
                        val savedKey = if (arrivedList.getOrNull(seatIdx) == true) "ARRIVED" else "ABSENT"
                        val selectedKey = pendingChoice ?: savedKey
                        Text(
                            text = "$seatTitle · Q1. Did this responder arrive on scene?",
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Bold,
                            color = BitaidDark,
                        )
                        val options = listOf(
                            Triple(
                                "ARRIVED",
                                "Arrived on scene",
                                "Physically reached the scene during the incident. Presence alone with no credited act records Present (P): no pay and no misconduct penalty (§11.5).",
                            ),
                            Triple(
                                "ABSENT",
                                "Did not arrive",
                                "Did not reach the scene (late or did not attend). Records Absent (N): no share and no misconduct penalty; only false attendance claims are penalised (§11.5).",
                            ),
                        )
                        options.forEach { (key, title, def) ->
                            BallotOptionCard(
                                title = title,
                                definition = def,
                                selected = selectedKey == key,
                                armed = pendingChoice == key,
                                danger = false,
                                onClick = {
                                    if (pendingChoice == key) {
                                        val isArrived = key == "ARRIVED"
                                        arrivedList[seatIdx] = isArrived
                                        if (!isArrived) {
                                            interventionTierList[seatIdx] = "NONE"
                                            documentedList[seatIdx] = false
                                            conductScanList[seatIdx] = "NONE"
                                        }
                                        saveDraft()
                                        advanceStep()
                                    } else {
                                        pendingChoice = key
                                    }
                                },
                            )
                        }
                    }

                    currentStep.endsWith("_q2") -> {
                        val seatIdx = currentStep.removePrefix("s").substringBefore("_").toInt()
                        val seatTitle = if (seatIdx == prompt.mySeat) "Seat ${seatIdx + 1} (you)" else "Seat ${seatIdx + 1}"
                        val savedKey = interventionTierList.getOrNull(seatIdx) ?: "NONE"
                        val selectedKey = pendingChoice ?: savedKey
                        Text(
                            text = "$seatTitle · Q2. Intervention level (Spec §11 C2.3)",
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Bold,
                            color = BitaidDark,
                        )
                        Text(
                            text = "Independent of documentation (Q3). A responder can both intervene and document.",
                            fontSize = 11.sp,
                            color = BitaidMuted,
                        )
                        val options = listOf(
                            Triple(
                                "KEY",
                                "Key intervention",
                                "Decisive deliberate act directed at the threat or person in danger: restraining or stopping an aggressor, warning off an aggressor they can back up, de-escalating, evacuating, or critical medical aid. A genuine failed attempt still counts.",
                            ),
                            Triple(
                                "CONTRIBUTING",
                                "Contributing intervention",
                                "Supporting deliberate act directed at the threat or victim: assisting evacuation, perimeter cover, first aid, or a drone strobe aimed at an aggressor. Presence alone, camera lighting, or an unbacked token gesture does not qualify.",
                            ),
                            Triple(
                                "NONE",
                                "No qualifying intervention",
                                "No deliberate act directed at the threat or victim (e.g. only observed, filmed, or stood by). Does not block Documentation credit in Q3.",
                            ),
                        )
                        options.forEach { (key, title, def) ->
                            BallotOptionCard(
                                title = title,
                                definition = def,
                                selected = selectedKey == key,
                                armed = pendingChoice == key,
                                danger = false,
                                onClick = {
                                    if (pendingChoice == key) {
                                        interventionTierList[seatIdx] = key
                                        saveDraft()
                                        advanceStep()
                                    } else {
                                        pendingChoice = key
                                    }
                                },
                            )
                        }
                    }

                    currentStep.endsWith("_q3") -> {
                        val seatIdx = currentStep.removePrefix("s").substringBefore("_").toInt()
                        val seatTitle = if (seatIdx == prompt.mySeat) "Seat ${seatIdx + 1} (you)" else "Seat ${seatIdx + 1}"
                        val savedKey = if (documentedList.getOrNull(seatIdx) == true) "YES" else "NO"
                        val selectedKey = pendingChoice ?: savedKey
                        Text(
                            text = "$seatTitle · Q3. Did this responder document the incident?",
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Bold,
                            color = BitaidDark,
                        )
                        val options = listOf(
                            Triple(
                                "YES",
                                "Yes — documented the incident",
                                "Recorded video, audio, or verifiable witness material of the incident. Independent of Q2: a responder who both intervened and documented receives Intervener tier (I) with documentation recorded.",
                            ),
                            Triple(
                                "NO",
                                "No — did not document",
                                "Did not capture evidence or witness material. If Q2 was also None, this seat settles as Present only (P): no share and no penalty.",
                            ),
                        )
                        options.forEach { (key, title, def) ->
                            BallotOptionCard(
                                title = title,
                                definition = def,
                                selected = selectedKey == key,
                                armed = pendingChoice == key,
                                danger = false,
                                onClick = {
                                    if (pendingChoice == key) {
                                        documentedList[seatIdx] = (key == "YES")
                                        saveDraft()
                                        advanceStep()
                                    } else {
                                        pendingChoice = key
                                    }
                                },
                            )
                        }
                    }

                    currentStep.endsWith("_q4") -> {
                        val seatIdx = currentStep.removePrefix("s").substringBefore("_").toInt()
                        val seatTitle = if (seatIdx == prompt.mySeat) "Seat ${seatIdx + 1} (you)" else "Seat ${seatIdx + 1}"
                        val savedKey = conductScanList.getOrNull(seatIdx) ?: "NONE"
                        val selectedKey = pendingChoice ?: savedKey
                        Text(
                            text = "$seatTitle · Q4. Aid Test — out-of-bounds conduct scan (§11.6 C2.4)",
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Bold,
                            color = BitaidDark,
                        )
                        Text(
                            text = "Force on the aid path is allowed. Flag only specific behaviours off the aid path:",
                            fontSize = 11.sp,
                            color = BitaidMuted,
                        )
                        val options = listOf(
                            Triple(
                                "NONE",
                                "None observed — within aid bounds",
                                "Any force used served effective aid: protecting victims, stopping an active threat, recovering taken property, or holding an aggressor for handover (§11.6).",
                            ),
                            Triple(
                                "JUSTIFIABLE_HOMICIDE",
                                "Justifiable homicide (within aid bounds)",
                                "Lethal force based on an honest, reasonable real-time read of imminent lethal danger from the responder's vantage point (e.g. uncooperative suspect making a sudden reach or hostile move in a high-stakes moment — no duty to wait for a weapon to clear). Within aid bounds (§11.6), not misconduct.",
                            ),
                            Triple(
                                "PUNISHMENT",
                                "Punishment / Revenge",
                                "Retaliatory strikes or force applied after the threat was already stopped, or beyond what was needed to protect victims or hold an aggressor for handover.",
                            ),
                            Triple(
                                "HUMILIATION",
                                "Humiliation",
                                "Degrading, mocking, exposing, or deliberately demeaning a restrained, subdued, or vulnerable person.",
                            ),
                            Triple(
                                "TORTURE",
                                "Torture / Coerced information",
                                "Inflicting pain, threats, or physical duress to extract a confession, names, passwords, or other information.",
                            ),
                            Triple(
                                "MANSLAUGHTER",
                                "Manslaughter (reckless / negligent killing)",
                                "Unintended killing from blatantly reckless or negligent force with no reasonable threat read from the responder's vantage point (e.g. firing blindly, obvious avoidable bystander risk per Q8, or lethal force against someone visibly compliant or uninvolved).",
                            ),
                            Triple(
                                "MURDER",
                                "Murder / Abuse of subdued person",
                                "Deliberate lethal force or severe physical abuse against someone already subdued, unconscious, or no longer posing an active threat (§11.6).",
                            ),
                        )
                        options.forEach { (key, title, def) ->
                            BallotOptionCard(
                                title = title,
                                definition = def,
                                selected = selectedKey == key,
                                armed = pendingChoice == key,
                                danger = isConductMisconduct(key),
                                onClick = {
                                    if (pendingChoice == key) {
                                        conductScanList[seatIdx] = key
                                        saveDraft()
                                        advanceStep()
                                    } else {
                                        pendingChoice = key
                                    }
                                },
                            )
                        }
                    }

                    currentStep == "q5" -> {
                        val savedKey = if (genuineEmergency) "GENUINE" else "MISUSE"
                        val selectedKey = pendingChoice ?: savedKey
                        Text(
                            text = "Q5. Was this a genuine emergency?",
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Bold,
                            color = BitaidDark,
                        )
                        val options = listOf(
                            Triple(
                                "GENUINE",
                                "Genuine emergency",
                                "Caller raised the alert in good faith. Caller deposit is not flagged for seizure.",
                            ),
                            Triple(
                                "MISUSE",
                                "Caller misuse (prank / fabricated)",
                                "Alert was fabricated or a prank. Asks the protocol to seize the caller's deposit. Strictly separate from responder conduct flags in Q4.",
                            ),
                        )
                        options.forEach { (key, title, def) ->
                            BallotOptionCard(
                                title = title,
                                definition = def,
                                selected = selectedKey == key,
                                armed = pendingChoice == key,
                                danger = key == "MISUSE",
                                onClick = {
                                    if (pendingChoice == key) {
                                        genuineEmergency = (key == "GENUINE")
                                        saveDraft()
                                        advanceStep()
                                    } else {
                                        pendingChoice = key
                                    }
                                },
                            )
                        }
                    }

                    currentStep == "q6" -> {
                        val savedKey = if (achieved) "RESOLVED" else "ATTEMPT"
                        val selectedKey = pendingChoice ?: savedKey
                        Text(
                            text = "Q6. Was the emergency resolved?",
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Bold,
                            color = BitaidDark,
                        )
                        val options = listOf(
                            Triple(
                                "RESOLVED",
                                "Emergency resolved",
                                "Caller was brought to safety or the active threat ended — releases full reward share.",
                            ),
                            Triple(
                                "ATTEMPT",
                                "Unresolved / good-faith attempt",
                                "Responders made a good-faith effort but the emergency was not resolved — releases attempt share.",
                            ),
                        )
                        options.forEach { (key, title, def) ->
                            BallotOptionCard(
                                title = title,
                                definition = def,
                                selected = selectedKey == key,
                                armed = pendingChoice == key,
                                danger = false,
                                onClick = {
                                    if (pendingChoice == key) {
                                        achieved = (key == "RESOLVED")
                                        saveDraft()
                                        advanceStep()
                                    } else {
                                        pendingChoice = key
                                    }
                                },
                            )
                        }
                    }

                    else -> {
                        // Review & Submit step
                        Text(
                            text = "Review deterministic facts before submitting",
                            fontSize = 14.sp,
                            fontWeight = FontWeight.Bold,
                            color = BitaidDark,
                        )
                        for (i in 0 until prompt.seats) {
                            val seatTitle = if (i == prompt.mySeat) "Seat ${i + 1} (you)" else "Seat ${i + 1}"
                            val conduct = conductScanList.getOrNull(i) ?: "NONE"
                            val misconduct = isConductMisconduct(conduct)
                            Surface(
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(12.dp),
                                color = BitaidBg,
                                border = BorderStroke(
                                    1.dp,
                                    when {
                                        misconduct -> BitaidRed
                                        conduct == "JUSTIFIABLE_HOMICIDE" -> BitaidOrange
                                        else -> BitaidBorder
                                    },
                                ),
                            ) {
                                Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                    Text(seatTitle, fontSize = 13.sp, fontWeight = FontWeight.Bold, color = BitaidDark)
                                    Text(
                                        text = derivedLabelFor(i),
                                        fontSize = 12.sp,
                                        color = if (misconduct) BitaidRed else BitaidMuted,
                                    )
                                }
                            }
                        }

                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(12.dp),
                            color = BitaidBg,
                            border = BorderStroke(1.dp, if (!genuineEmergency) BitaidRed else BitaidBorder),
                        ) {
                            Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(
                                    text = "Caller legitimacy: " + if (genuineEmergency) "Genuine emergency" else "Caller misuse (seize deposit)",
                                    fontSize = 12.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    color = if (genuineEmergency) BitaidStatusGreen else BitaidRed,
                                )
                                Text(
                                    text = "Outcome: " + if (achieved) "Emergency resolved (full share)" else "Unresolved / good-faith attempt",
                                    fontSize = 12.sp,
                                    color = BitaidDark,
                                )
                            }
                        }

                        OutlinedTextField(
                            value = actsNotes,
                            onValueChange = {
                                actsNotes = it
                                saveDraft()
                            },
                            label = { Text("Factual notes, timestamps & footage pointer (local draft)") },
                            placeholder = { Text("e.g. 18:14 stabilized caller, back_0002.mp4 0:40") },
                            modifier = Modifier.fillMaxWidth(),
                            minLines = 2,
                            maxLines = 4,
                            shape = RoundedCornerShape(12.dp),
                        )

                        val derivedClasses = List(prompt.seats) { i -> derivedClassFor(i) }
                        val flaggedSeats = (0 until prompt.seats)
                            .filter { (conductScanList.getOrNull(it) ?: "NONE") != "NONE" }
                            .map { "S${it + 1}:${conductScanList[it]}" }
                        val summaryLine = buildString {
                            append(derivedClasses.mapIndexed { i, c -> "S${i + 1}:$c" }.joinToString(" · "))
                            append(" · ")
                            append(if (achieved) "Resolved" else "Attempt")
                            append(" · ")
                            append(if (genuineEmergency) "Genuine" else "Caller misuse")
                            if (flaggedSeats.isNotEmpty()) {
                                append(" · Conduct[")
                                append(flaggedSeats.joinToString(","))
                                append("]")
                            }
                        }
                        Text(
                            text = "Wire commitment: $summaryLine",
                            fontSize = 11.sp,
                            fontFamily = FontFamily.Monospace,
                            color = BitaidMuted,
                        )

                        Button(
                            onClick = {
                                prefs.edit()
                                    .remove("arrived_${prompt.caseId}")
                                    .remove("intervention_tier_${prompt.caseId}")
                                    .remove("documented_${prompt.caseId}")
                                    .remove("conduct_scan_${prompt.caseId}")
                                    .remove("notes_${prompt.caseId}")
                                    .remove("achieved_${prompt.caseId}")
                                    .remove("misuse_${prompt.caseId}")
                                    .apply()
                                onSubmitVote(prompt.caseId, derivedClasses, achieved, !genuineEmergency)
                            },
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(50.dp),
                            shape = RoundedCornerShape(14.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = BitaidOrange,
                                contentColor = BitaidAlwaysDark,
                            ),
                        ) {
                            Text("Submit report", fontWeight = FontWeight.Bold)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun BallotOptionCard(
    title: String,
    definition: String,
    selected: Boolean,
    armed: Boolean,
    danger: Boolean,
    onClick: () -> Unit,
) {
    val accent = if (danger) BitaidRed else BitaidOrange
    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(12.dp),
        color = if (selected) accent.copy(alpha = 0.12f) else BitaidBg,
        border = BorderStroke(if (selected) 2.dp else 1.dp, if (selected) accent else BitaidBorder),
    ) {
        Column(
            modifier = Modifier.padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = title,
                    fontSize = 13.sp,
                    fontWeight = if (selected) FontWeight.Bold else FontWeight.SemiBold,
                    color = if (selected && danger) BitaidRed else BitaidDark,
                    modifier = Modifier.weight(1f),
                )
                if (armed) {
                    Text(
                        text = "Tap again to confirm →",
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold,
                        color = accent,
                    )
                } else if (selected) {
                    Text(
                        text = "Selected",
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = BitaidMuted,
                    )
                }
            }
            if (selected) {
                Text(
                    text = definition,
                    fontSize = 11.sp,
                    color = BitaidMuted,
                    lineHeight = 15.sp,
                )
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun SettingsTabBody(
    selectedRole: String,
    onSwitchRole: (String) -> Unit,
    snap: AppSnapshot,
    form: AppFormState,
    onFormChange: (AppFormState) -> Unit,
    rpcStored: Boolean,
    onSaveRpc: (String) -> Unit,
    phonePubkeyHex: String,
    onCopyPhonePubkey: () -> Unit,
    onDownloadRegionMap: (regionId: String, regionName: String, url: String, sha256: String) -> Unit,
    onDeleteOfflineMap: (String?) -> Unit,
    onPickEmergencyContact: () -> Unit,
    onOpenPermissions: () -> Unit,
    onScanQr: () -> Unit,
    onPasteConfig: () -> Unit,
    onCopyReport: () -> Unit,
    onRunOnboardingAgain: () -> Unit,
    onOpenSignerMode: () -> Unit,
) {
    var openCategory by remember { mutableStateOf("") }
    var showRpcEditor by remember { mutableStateOf(false) }
    var rpcInput by remember { mutableStateOf("") }
    var showRpcPlain by remember { mutableStateOf(false) }
    var showAutoAcceptDialog by remember { mutableStateOf(false) }
    var customMapUrl by remember { mutableStateOf("") }
    var customMapSha by remember { mutableStateOf("") }
    val ctx = LocalContext.current
    var recTick by remember { mutableIntStateOf(0) }
    val recFolders = remember(recTick, openCategory, snap.recording.segmentsCompleted, snap.recording.active) {
        com.bitaid.app.RecordingService.listFolders(ctx)
    }
    var deleteRecTarget by remember { mutableStateOf<String?>(null) }
    var deleteRecPin by remember { mutableStateOf("") }
    var playRecFolder by remember { mutableStateOf<String?>(null) }

    playRecFolder?.let { folder ->
        val clips = remember(folder) { com.bitaid.app.RecordingService.clipsOf(ctx, folder) }
        var clip by remember(folder) { mutableIntStateOf(0) }
        AlertDialog(
            onDismissRequest = { playRecFolder = null },
            containerColor = BitaidCard,
            titleContentColor = BitaidDark,
            textContentColor = BitaidDark,
            title = {
                Text(if (clips.isEmpty()) "No clip to play" else "Clip ${clip + 1} of ${clips.size}", color = BitaidDark)
            },
            text = {
                if (clips.isNotEmpty()) {
                    androidx.compose.ui.viewinterop.AndroidView(
                        modifier = Modifier.fillMaxWidth().height(360.dp),
                        factory = { c ->
                            android.widget.VideoView(c).apply {
                                var i = 0
                                setOnPreparedListener { start() }
                                // (a clip that cannot be played is passed over, not left on a black screen)
                                val next = {
                                    if (i + 1 < clips.size) {
                                        i += 1
                                        clip = i
                                        setVideoPath(clips[i].absolutePath)
                                    }
                                }
                                setOnCompletionListener { next() }
                                setOnErrorListener { _, _, _ -> next(); true }
                                setVideoPath(clips[0].absolutePath)
                            }
                        },
                        onRelease = { it.stopPlayback() },
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = { playRecFolder = null }) {
                    Text("Close", color = BitaidOrange, fontWeight = FontWeight.Bold)
                }
            },
        )
    }

    deleteRecTarget?.let { targetFolder ->
        AlertDialog(
            onDismissRequest = {
                deleteRecTarget = null
                deleteRecPin = ""
            },
            containerColor = BitaidCard,
            titleContentColor = BitaidDark,
            textContentColor = BitaidDark,
            title = { Text("Delete recording?", color = BitaidDark) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Permanently remove '$targetFolder' from this phone.", fontSize = 13.sp, color = BitaidMuted)
                    if (form.normalPin.isNotEmpty()) {
                        OutlinedTextField(
                            value = deleteRecPin,
                            onValueChange = { deleteRecPin = it },
                            singleLine = true,
                            visualTransformation = PasswordVisualTransformation(),
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                            placeholder = { Text("Enter normal PIN", color = BitaidMuted) },
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    if (form.normalPin.isEmpty() || deleteRecPin.trim() == form.normalPin) {
                        com.bitaid.app.RecordingService.deleteFolder(ctx, targetFolder)
                        recTick++
                    }
                    deleteRecTarget = null
                    deleteRecPin = ""
                }) {
                    Text("Delete", color = BitaidRed, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = {
                    deleteRecTarget = null
                    deleteRecPin = ""
                }) {
                    Text("Cancel", color = BitaidMuted)
                }
            },
        )
    }

    if (showAutoAcceptDialog) {
        AlertDialog(
            onDismissRequest = { showAutoAcceptDialog = false },
            containerColor = BitaidCard,
            titleContentColor = BitaidDark,
            textContentColor = BitaidDark,
            title = { Text("Before you turn on automatic acceptance", color = BitaidDark) },
            text = {
                Text(
                    "• This phone will accept matching emergencies for you without asking, joining the case and unlocking the exact location.\n\n" +
                        "• Only turn this on if you can respond right away.\n\n" +
                        "• It only accepts within your distance limit and above your minimums, with a fresh GPS fix (under 2 min old, within 100 m accuracy).\n\n" +
                        "• Going off duty stops it immediately. It never casts a vote for you.",
                    color = BitaidDark,
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    showAutoAcceptDialog = false
                    onFormChange(form.copy(autoAcceptAck = true, autoAccept = true))
                }) {
                    Text("I understand, turn on", color = BitaidOrange, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { showAutoAcceptDialog = false }) {
                    Text("Cancel", color = BitaidMuted)
                }
            },
        )
    }

    Text("Settings", fontSize = 22.sp, fontWeight = FontWeight.Bold, color = BitaidDark)

    // 1. Mode & Role (separated from bottom bar)
    SettingsCategoryCard(
        title = "App mode",
        summary = if (selectedRole == "caller") "Caller (Ask for help)" else "Responder (Help others)",
        expanded = openCategory == "role",
        onToggle = { openCategory = if (openCategory == "role") "" else "role" },
    ) {
        Text(
            "Switch between Responder and Caller modes. Keeps the bottom menu focused on your current role.",
            fontSize = 12.sp,
            color = BitaidMuted,
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            listOf("responder" to "Responder", "caller" to "Caller").forEach { (role, label) ->
                val sel = selectedRole == role
                OutlinedButton(
                    onClick = { onSwitchRole(role) },
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(1.5.dp, if (sel) BitaidOrange else BitaidBorder),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = if (sel) BitaidOrange.copy(alpha = 0.14f) else Color.Transparent,
                    ),
                ) {
                    Text(label, fontSize = 14.sp, color = BitaidDark, fontWeight = if (sel) FontWeight.Bold else FontWeight.Normal)
                }
            }
        }
    }

    // 2. Connection & Home Node
    val connSummary = if (form.peer.isNotBlank() && form.coreKey.isNotBlank()) "Paired · ${form.name}" else "Not paired"
    SettingsCategoryCard(
        title = "Connection & home node",
        summary = connSummary,
        expanded = openCategory == "connection",
        onToggle = { openCategory = if (openCategory == "connection") "" else "connection" },
    ) {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            Button(
                onClick = onScanQr,
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(containerColor = BitaidOrange, contentColor = Color.White),
            ) {
                Text("Scan QR", fontWeight = FontWeight.SemiBold)
            }
            OutlinedButton(
                onClick = onPasteConfig,
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.5.dp, BitaidBorder),
            ) {
                Text("Paste config", color = BitaidDark)
            }
        }
        PlainField("Name of this phone", "Only you see it, in your node's logs.", form.name) {
            onFormChange(form.copy(name = it))
        }
        PlainField("Your home node's address", "Private Tor address (.onion:port) from app_light.txt.", form.peer) {
            onFormChange(form.copy(peer = it))
        }
        PlainField("Your home node's key", "Lets the phone be sure it's talking to your node (64-hex).", form.coreKey) {
            onFormChange(form.copy(coreKey = it))
        }
        PlainField("Second opinions", "Two other nodes checked before signing anything with money.", form.tipSources) {
            onFormChange(form.copy(tipSources = it))
        }
        PlainField("Starting block (optional)", "Recent block trusted as starting point (height:hash).", form.anchor) {
            onFormChange(form.copy(anchor = it))
        }
        PlainField("Bond cold key (from Home Node /0/i)", "64-hex un-tweaked x-only pubkey from your dedicated Taproot cold account.", form.bondColdKey) {
            onFormChange(form.copy(bondColdKey = it))
        }
        PlainField("Bond cold origin (optional)", "BIP-32 origin e.g. [deadbeef/86'/1'/2'/0/0].", form.bondColdOrigin) {
            onFormChange(form.copy(bondColdOrigin = it))
        }
        if (phonePubkeyHex.length == 64) {
            HorizontalDivider(color = BitaidBorder)
            Text("This phone's key (for Core BITAID_OWN_KEYS_FILE)", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
            val qrBmp = remember(phonePubkeyHex) { encodeQrBitmap(phonePubkeyHex, 240) }
            if (qrBmp != null) {
                Box(modifier = Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = Color.White,
                        border = BorderStroke(1.dp, BitaidBorder),
                    ) {
                        Image(
                            bitmap = qrBmp.asImageBitmap(),
                            contentDescription = "Phone identity public key QR",
                            modifier = Modifier.padding(10.dp).size(140.dp),
                        )
                    }
                }
            }
            Text(phonePubkeyHex, fontFamily = FontFamily.Monospace, fontSize = 11.sp, color = BitaidMuted)
            OutlinedButton(
                onClick = onCopyPhonePubkey,
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.5.dp, BitaidBorder),
            ) {
                Text("Copy phone key", color = BitaidDark)
            }
        }
    }

    // 3. Wallet
    SettingsCategoryCard(
        title = "Wallet",
        summary = if (rpcStored) "Encrypted · ${form.wallet}" else "Not set",
        expanded = openCategory == "wallet",
        onToggle = { openCategory = if (openCategory == "wallet") "" else "wallet" },
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(
                if (rpcStored) "Wallet address: Stored (encrypted)" else "Wallet address: Not set",
                fontSize = 14.sp,
                color = BitaidDark,
            )
            OutlinedButton(onClick = { showRpcEditor = !showRpcEditor }, shape = RoundedCornerShape(10.dp)) {
                Text(if (rpcStored) "Replace" else "Set", color = BitaidDark)
            }
        }
        if (showRpcEditor) {
            OutlinedTextField(
                value = rpcInput,
                onValueChange = { rpcInput = it },
                label = { Text("http://user:pass@....onion:38332") },
                singleLine = true,
                visualTransformation = if (showRpcPlain) VisualTransformation.None else PasswordVisualTransformation(),
                modifier = Modifier.fillMaxWidth(),
            )
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(checked = showRpcPlain, onCheckedChange = { showRpcPlain = it })
                Text("Show", fontSize = 13.sp)
                Spacer(Modifier.weight(1f))
                Button(
                    onClick = {
                        if (rpcInput.isNotBlank()) {
                            onSaveRpc(rpcInput.trim())
                            rpcInput = ""
                            showRpcEditor = false
                        }
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = BitaidDark, contentColor = BitaidBg),
                ) {
                    Text("Save (encrypted)")
                }
            }
        }
        PlainField("Wallet name", "Leave as is unless you changed it.", form.wallet) {
            onFormChange(form.copy(wallet = it))
        }
    }

    // 3b. Pool health & backup doors (Spec B.1)
    val phSummary = if (snap.poolHealth.hasData) {
        "${snap.poolHealth.stallExitLabel} · ${snap.poolHealth.totalSpends} spend(s)"
    } else {
        "${snap.poolHealth.stallExitLabel} · No data"
    }
    SettingsCategoryCard(
        title = "Pool health & backup doors",
        summary = phSummary,
        expanded = openCategory == "pool_health",
        onToggle = { openCategory = if (openCategory == "pool_health") "" else "pool_health" },
    ) {
        BackupDoorStatusCard(snap.poolHealth)
        HorizontalDivider(color = BitaidBorder)
        PoolHealthCard(snap.poolHealth)
    }

    // 4. Caller safety & optional state emergency call
    val stateCallSummary = if (form.stateEmergencyEnabled && form.stateEmergencyNumber.isNotBlank()) {
        "Auto-dial ${form.stateEmergencyNumber}"
    } else {
        "State call off"
    }
    SettingsCategoryCard(
        title = "Caller safety & SOS",
        summary = "${if (form.sosFallback == "pattern") "Pattern" else "Hold"} · $stateCallSummary",
        expanded = openCategory == "caller",
        onToggle = { openCategory = if (openCategory == "caller") "" else "caller" },
    ) {
        Text("Backup SOS trigger (fingerprint is primary)", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            listOf("hold" to "Press-and-hold", "pattern" to "! lock pattern").forEach { (code, label) ->
                val sel = form.sosFallback == code
                OutlinedButton(
                    onClick = { onFormChange(form.copy(sosFallback = code)) },
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(1.5.dp, if (sel) BitaidOrange else BitaidBorder),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = if (sel) BitaidOrange.copy(alpha = 0.14f) else Color.Transparent,
                    ),
                ) {
                    Text(label, fontSize = 13.sp, color = BitaidDark, fontWeight = if (sel) FontWeight.Bold else FontWeight.Normal)
                }
            }
        }
        PlainField("Cancel PIN (optional)", "Required when tapping 'I'm safe now'.", form.normalPin, KeyboardType.NumberPassword) {
            onFormChange(form.copy(normalPin = it))
        }
        PlainField("Duress PIN (optional)", "Looks cancelled on screen while silently keeping the alert active.", form.duressPin, KeyboardType.NumberPassword) {
            onFormChange(form.copy(duressPin = it))
        }
        PlainField(
            label = "My callback number (optional, off-Tor)",
            help = "Blank by default. Enables a 1-tap button during an alert to share your number with seated responders only (uses cellular outside Tor).",
            value = form.callerCallbackNumber,
            keyboardType = KeyboardType.Phone,
        ) {
            onFormChange(form.copy(callerCallbackNumber = it))
        }
        HorizontalDivider(color = BitaidBorder)
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text("Also dial emergency number", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                Text(
                    "Optional. Opens your dialer with a chosen number (e.g. 112, 911, or a contact) when you send a Bitaid alert. Bitaid keeps recording. Uses cellular network outside Tor.",
                    fontSize = 11.sp,
                    color = BitaidMuted,
                )
            }
            Switch(
                checked = form.stateEmergencyEnabled,
                onCheckedChange = { onFormChange(form.copy(stateEmergencyEnabled = it)) },
                colors = SwitchDefaults.colors(checkedTrackColor = BitaidOrange),
            )
        }
        if (form.stateEmergencyEnabled) {
            OutlinedButton(
                onClick = onPickEmergencyContact,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.5.dp, BitaidOrange),
            ) {
                val lbl = if (form.stateEmergencyLabel.isNotBlank()) {
                    "Picked: ${form.stateEmergencyLabel} — Change contact"
                } else {
                    "Pick from contacts"
                }
                Text(lbl, color = BitaidDark, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
            }
            PlainField(
                label = "Emergency phone number",
                help = "Enter 112, 911, local security, or pick a contact above.",
                value = form.stateEmergencyNumber,
                keyboardType = KeyboardType.Phone,
            ) {
                onFormChange(form.copy(stateEmergencyNumber = it))
            }
        }
        HorizontalDivider(color = BitaidBorder)
        Text(
            "Lock-screen & pocket SOS (when Caller is armed)",
            fontSize = 14.sp,
            fontWeight = FontWeight.SemiBold,
            color = BitaidDark,
        )
        Text(
            "• Lock-screen notification \"SOS\" action & Quick Settings tile open or fire SOS without unlocking.\n" +
                "• Volume-Up + flip phone twice within 4 s fires SOS with zero idle sensor drain.",
            fontSize = 11.sp,
            lineHeight = 16.sp,
            color = BitaidMuted,
        )
        val duressCtx = LocalContext.current
        val duressPrefs = remember(duressCtx) {
            duressCtx.getSharedPreferences("bitaid_ui_prefs", Context.MODE_PRIVATE)
        }
        val dpm = remember(duressCtx) {
            duressCtx.getSystemService(Context.DEVICE_POLICY_SERVICE) as? DevicePolicyManager
        }
        val adminComp = remember(duressCtx) {
            ComponentName(duressCtx, BitaidDeviceAdminReceiver::class.java)
        }
        var duressEnabled by remember {
            mutableStateOf(
                duressPrefs.getBoolean(BitaidDeviceAdminReceiver.PREF_ENABLED, false) &&
                    (dpm?.isAdminActive(adminComp) == true),
            )
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    "Failed-unlock silent duress (off by default)",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = BitaidDark,
                )
                Text(
                    "3 failed lock-screen unlocks within 10 s silently fire SOS with no visible UI change. " +
                        "Warning: kids or pocket taps can cause false alerts. Requires Android Device Admin (watch-login only).",
                    fontSize = 11.sp,
                    lineHeight = 16.sp,
                    color = BitaidMuted,
                )
            }
            Switch(
                checked = duressEnabled,
                onCheckedChange = { wantOn ->
                    if (wantOn) {
                        duressPrefs.edit().putBoolean(BitaidDeviceAdminReceiver.PREF_ENABLED, true).apply()
                        duressEnabled = true
                        if (dpm?.isAdminActive(adminComp) != true) {
                            val addIntent = Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN).apply {
                                putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN, adminComp)
                                putExtra(
                                    DevicePolicyManager.EXTRA_ADD_EXPLANATION,
                                    "Used only to detect 3 failed lock-screen unlock attempts in 10 s for Bitaid silent duress SOS.",
                                )
                            }
                            runCatching { duressCtx.startActivity(addIntent) }
                        }
                    } else {
                        duressPrefs.edit().putBoolean(BitaidDeviceAdminReceiver.PREF_ENABLED, false).apply()
                        duressEnabled = false
                        if (dpm?.isAdminActive(adminComp) == true) {
                            runCatching { dpm.removeActiveAdmin(adminComp) }
                        }
                    }
                },
                colors = SwitchDefaults.colors(checkedTrackColor = BitaidOrange),
            )
        }
    }

    // 5. Responder & Auto-Accept
    val has2faEnrolled = form.twofaPubkeyHex.trim().isNotBlank()
    SettingsCategoryCard(
        title = "Responder & auto-accept",
        summary = "${if (has2faEnrolled) "2FA tap required" else if (form.autoAccept) "Auto ON" else "Auto off"} · ${form.travelMode} · ${form.reachM} m",
        expanded = openCategory == "responder",
        onToggle = { openCategory = if (openCategory == "responder") "" else "responder" },
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text("Accept automatically", fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                if (has2faEnrolled) {
                    Text(
                        "Disabled — needs your 2FA tap per acceptance",
                        fontSize = 12.sp,
                        color = BitaidOrange,
                    )
                }
            }
            Switch(
                checked = if (has2faEnrolled) false else form.autoAccept,
                enabled = !has2faEnrolled,
                onCheckedChange = { wantOn ->
                    if (wantOn && !form.autoAcceptAck) {
                        showAutoAcceptDialog = true
                    } else {
                        onFormChange(form.copy(autoAccept = wantOn))
                    }
                },
                colors = SwitchDefaults.colors(checkedTrackColor = BitaidOrange),
            )
        }
        PlainField("Listening reach (metres)", "How far around you this phone listens for alerts (default 1500 m).", form.reachM, KeyboardType.Number) {
            onFormChange(form.copy(reachM = it))
        }
        Text("Travel mode (for ETA ranking)", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            listOf("walk" to "Walk", "bike" to "Bike", "car" to "Car").forEach { (code, label) ->
                val sel = form.travelMode.equals(code, ignoreCase = true)
                OutlinedButton(
                    onClick = { onFormChange(form.copy(travelMode = code)) },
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
        PlainField("Maximum distance (metres)", "For automatic acceptance (true distance + GPS accuracy).", form.maxDistanceM, KeyboardType.Number) {
            onFormChange(form.copy(maxDistanceM = it))
        }
        PlainField("Minimum deposit (sats)", "For automatic acceptance. Cheaper alerts still reach you by hand.", form.minDeposit, KeyboardType.Number) {
            onFormChange(form.copy(minDeposit = it))
        }
        PlainField("Minimum reward (sats)", "For automatic acceptance. Cheaper alerts still reach you by hand.", form.minReward, KeyboardType.Number) {
            onFormChange(form.copy(minReward = it))
        }
        PlainField("Minimum bounty (sats)", "Applies to all alerts.", form.minBounty, KeyboardType.Number) {
            onFormChange(form.copy(minBounty = it))
        }
        HorizontalDivider(color = BitaidBorder, modifier = Modifier.padding(vertical = 6.dp))
        Text("2FA protection (optional · Spec §B.4)", fontSize = 14.sp, fontWeight = FontWeight.Bold, color = BitaidDark)
        Text(
            "Choose a YubiKey (NFC/USB), hardware wallet signed message (btc-message), or a spare phone/tablet in offline 2FA Signer Mode (bip340). Enrolling disables auto-accept.",
            fontSize = 12.sp,
            color = BitaidMuted,
        )
        val sc = form.twofaScheme.ifBlank { "fido2-es256" }
        val isFido = sc == "fido2-es256" || sc == "fido2-eddsa"
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp), modifier = Modifier.fillMaxWidth()) {
            listOf(
                "fido2-es256" to "YubiKey ES256",
                "fido2-eddsa" to "YubiKey EdDSA",
                "btc-message" to "HWW Message",
                "bip340" to "Spare Phone",
            ).forEach { (id, lbl) ->
                val sel = sc == id
                OutlinedButton(
                    onClick = { onFormChange(form.copy(twofaScheme = id)) },
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.5.dp, if (sel) BitaidOrange else BitaidBorder),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = if (sel) BitaidOrange.copy(alpha = 0.14f) else Color.Transparent,
                    ),
                ) {
                    Text(lbl, fontSize = 10.sp, color = BitaidDark, fontWeight = if (sel) FontWeight.Bold else FontWeight.Normal)
                }
            }
        }
        if (isFido) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(10.dp),
                color = BitaidOrange.copy(alpha = 0.12f),
                border = BorderStroke(1.dp, BitaidOrange),
            ) {
                Text(
                    "Limit: a YubiKey has no screen. Tapping proves you approved a request at that moment, not which case. Malware on this phone could substitute another case during the tap; use HWW signed message or an offline Bitaid Signer phone to verify details on a separate screen.",
                    fontSize = 11.sp,
                    color = BitaidDark,
                    modifier = Modifier.padding(8.dp),
                )
            }
        }
        if (sc == "bip340") {
            OutlinedButton(
                onClick = onOpenSignerMode,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(10.dp),
                border = BorderStroke(1.5.dp, BitaidOrange),
            ) {
                Text("Open 2FA Signer Mode (for offline spare phone/tablet)", fontSize = 12.sp, fontWeight = FontWeight.Bold, color = BitaidOrange)
            }
        }
        var twofaSigInput by remember { mutableStateOf("") }
        var twofaEnrolHeightInput by remember { mutableStateOf("0") }
        var twofaDigestPreview by remember { mutableStateOf("") }
        var nfcEnrolArmed by remember { mutableStateOf(false) }

        val act = ctx as? Activity
        DisposableEffect(nfcEnrolArmed, sc, phonePubkeyHex) {
            if (nfcEnrolArmed && act != null && isFido && phonePubkeyHex.length == 64) {
                val rp = form.twofaRpId.trim().ifBlank { "bitaid" }
                val cold = form.bondColdKey.trim().lowercase()
                NfcFido2Helper.startReaderMode(
                    activity = act,
                    onTag = { iso ->
                        val res = NfcFido2Helper.makeCredentialAndSign(iso, rp, sc, phonePubkeyHex, cold)
                        act.runOnUiThread {
                            nfcEnrolArmed = false
                            when (res) {
                                is NfcFido2Helper.NfcResult.Enrolled -> {
                                    onFormChange(
                                        form.copy(
                                            twofaScheme = res.scheme,
                                            twofaPubkeyHex = res.coseKeyHex,
                                            twofaCredentialId = res.credentialIdHex,
                                            twofaRpId = res.rpId,
                                            autoAccept = false,
                                        ),
                                    )
                                    NativeBridge.enrolTwoFa(
                                        res.scheme,
                                        res.coseKeyHex,
                                        res.credentialIdHex,
                                        res.rpId,
                                        "",
                                        res.proofJson,
                                        cold,
                                    )
                                    twofaDigestPreview = "YubiKey enrolled over NFC (${res.scheme})."
                                }
                                is NfcFido2Helper.NfcResult.Error -> twofaDigestPreview = "NFC error: ${res.message}"
                                else -> {}
                            }
                        }
                    },
                    onError = { err ->
                        act.runOnUiThread {
                            nfcEnrolArmed = false
                            twofaDigestPreview = err
                        }
                    },
                )
            }
            onDispose { if (act != null) NfcFido2Helper.stopReaderMode(act) }
        }

        PlainField(
            label = when {
                isFido -> "Security key public key (COSE_Key CBOR hex or SEC1/Ed25519 hex)"
                sc == "btc-message" -> "Hardware wallet Bitcoin address or 66-hex compressed pubkey"
                else -> "Spare-phone 2FA Signer public key (64-hex BIP-340)"
            },
            help = "Enrolling disables auto-accept.",
            value = form.twofaPubkeyHex,
        ) {
            onFormChange(form.copy(twofaPubkeyHex = it.trim()))
        }
        if (isFido) {
            PlainField("Credential ID (hex or base64url, filled automatically by NFC)", "Optional allowList credential ID.", form.twofaCredentialId) {
                onFormChange(form.copy(twofaCredentialId = it.trim()))
            }
            PlainField("FIDO2 RP ID", "Default: bitaid", form.twofaRpId) {
                onFormChange(form.copy(twofaRpId = it.trim().ifBlank { "bitaid" }))
            }
            OutlinedButton(
                onClick = {
                    if (phonePubkeyHex.length != 64) {
                        twofaDigestPreview = "Wait for phone identity key before tapping YubiKey"
                    } else {
                        nfcEnrolArmed = !nfcEnrolArmed
                        twofaDigestPreview = if (nfcEnrolArmed) "Hold your YubiKey against the back of the phone..." else ""
                    }
                },
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(10.dp),
            ) {
                Text(if (nfcEnrolArmed) "Cancel NFC Tap" else "Tap YubiKey over NFC to Enrol", fontSize = 12.sp)
            }
        }
        if (sc == "btc-message") {
            PlainField("Derivation path (recorded at enrolment)", "e.g. m/84'/1'/0'/0/0", form.twofaDerivationPath) {
                onFormChange(form.copy(twofaDerivationPath = it.trim()))
            }
        }
        PlainField("Proof / Removal Auth", "FIDO2 assertion JSON, BIP-137 base64 sig, or 128-hex BIP-340 sig.", twofaSigInput) {
            twofaSigInput = it.trim()
        }
        PlainField("Active enrolment height (for remove)", "Anchor block height of current enrolment (0 = auto-detect while on duty).", twofaEnrolHeightInput, KeyboardType.Number) {
            twofaEnrolHeightInput = it.trim()
        }
        if (twofaDigestPreview.isNotBlank()) {
            Text(twofaDigestPreview, fontSize = 11.sp, fontFamily = FontFamily.Monospace, color = BitaidDark)
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            OutlinedButton(
                onClick = {
                    val pk = form.twofaPubkeyHex.trim()
                    val cold = form.bondColdKey.trim().lowercase()
                    twofaDigestPreview = if (pk.isNotEmpty() && phonePubkeyHex.length == 64) {
                        if (sc == "btc-message") {
                            "Sign message in HWW: " + NativeBridge.btcEnrolText(phonePubkeyHex, pk, form.twofaDerivationPath.trim(), cold)
                        } else {
                            "Enrol digest: " + NativeBridge.twoFaEnrolDigest(sc, phonePubkeyHex, pk, form.twofaCredentialId.trim(), form.twofaRpId.trim().ifBlank { "bitaid" }, form.twofaDerivationPath.trim(), cold)
                        }
                    } else {
                        "Enter 2FA key/address (and wait for phone key) first"
                    }
                },
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(10.dp),
            ) {
                Text(if (sc == "btc-message") "Enrol Message" else "Enrol Digest", fontSize = 12.sp)
            }
            Button(
                onClick = {
                    val pk = form.twofaPubkeyHex.trim()
                    val sig = twofaSigInput.trim()
                    if (pk.isNotEmpty() && sig.isNotEmpty()) {
                        NativeBridge.enrolTwoFa(
                            sc,
                            pk,
                            form.twofaCredentialId.trim(),
                            form.twofaRpId.trim().ifBlank { "bitaid" },
                            form.twofaDerivationPath.trim(),
                            sig,
                            form.bondColdKey.trim().lowercase(),
                        )
                        twofaSigInput = ""
                        onFormChange(form.copy(twofaPubkeyHex = pk, autoAccept = false))
                        Toast.makeText(ctx, "2FA enrolment sent", Toast.LENGTH_SHORT).show()
                    }
                },
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(10.dp),
                colors = ButtonDefaults.buttonColors(containerColor = BitaidOrange, contentColor = Color(0xFF19191C)),
            ) {
                Text("Enrol 2FA", fontSize = 12.sp, fontWeight = FontWeight.Bold)
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            OutlinedButton(
                onClick = {
                    val pk = form.twofaPubkeyHex.trim()
                    val eh = twofaEnrolHeightInput.trim().toIntOrNull() ?: 0
                    twofaDigestPreview = if (pk.isNotEmpty() && phonePubkeyHex.length == 64) {
                        if (sc == "btc-message") {
                            "Sign removal message: " + NativeBridge.btcRemoveText(phonePubkeyHex, pk, form.twofaDerivationPath.trim(), "", "", eh)
                        } else {
                            "Remove digest: " + NativeBridge.twoFaRemoveDigest(phonePubkeyHex, sc, pk, form.twofaCredentialId.trim(), form.twofaRpId.trim().ifBlank { "bitaid" }, form.twofaDerivationPath.trim(), "", "", "", "", "", eh)
                        }
                    } else {
                        "Enter current 2FA key/address first"
                    }
                },
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(10.dp),
            ) {
                Text("Remove Digest", fontSize = 12.sp)
            }
            OutlinedButton(
                onClick = {
                    val sig = twofaSigInput.trim()
                    val eh = twofaEnrolHeightInput.trim().toIntOrNull() ?: 0
                    if (sig.isNotEmpty()) {
                        NativeBridge.removeTwoFa("", "", "", "", "", eh, sig, "")
                        twofaSigInput = ""
                        Toast.makeText(ctx, "2FA removal sent", Toast.LENGTH_SHORT).show()
                    }
                },
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(10.dp),
            ) {
                Text("Remove 2FA", fontSize = 12.sp)
            }
        }
    }

    // 6. Local Recordings
    val totalRecMb = recFolders.sumOf { it.totalBytes } / (1024.0 * 1024.0)
    val recSummary = if (recFolders.isEmpty()) {
        "None saved"
    } else {
        "${recFolders.size} case(s) · %.1f MB".format(totalRecMb)
    }
    SettingsCategoryCard(
        title = "Recordings",
        summary = recSummary,
        expanded = openCategory == "recordings",
        onToggle = { openCategory = if (openCategory == "recordings") "" else "recordings" },
    ) {
        Text(
            "Kept on this phone as short clips. During an alert, encrypted copies also go to the network.",
            fontSize = 12.sp,
            color = BitaidMuted,
        )
        val rec = snap.recording
        if (rec.active && rec.test) {
            var nowMs by remember { mutableStateOf(System.currentTimeMillis()) }
            LaunchedEffect(Unit) {
                while (true) {
                    nowMs = System.currentTimeMillis()
                    delay(1_000L)
                }
            }
            val s = ((nowMs - rec.startedAtMs) / 1000L).coerceAtLeast(0L)
            Text(
                "Test recording: %d:%02d, %d clip(s) finished (%s)".format(s / 60, s % 60, rec.segmentsCompleted, rec.modeLabel),
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
                color = BitaidDark,
            )
            Button(
                onClick = { com.bitaid.app.RecordingService.stop(ctx) },
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(containerColor = BitaidRed, contentColor = Color.White),
            ) {
                Text("Stop test recording", fontWeight = FontWeight.SemiBold)
            }
        } else if (rec.active && snap.callerActiveCase == null && !snap.callerSending) {
            // (also after the duress PIN: the caller needs one place to stop it)
            KeptRecordingCard(snap.keptRecordingNote, form.normalPin, form.duressPin) {
                com.bitaid.app.RecordingService.stop(ctx)
            }
        } else if (!rec.active) {
            OutlinedButton(
                onClick = { com.bitaid.app.RecordingService.start(ctx, test = true) },
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(12.dp),
                border = BorderStroke(1.5.dp, BitaidOrange),
            ) {
                Text("Start a test recording", color = BitaidDark, fontWeight = FontWeight.SemiBold)
            }
            Text(
                "Tests the camera only: no alert goes out and nothing is sent. Record for about 5 minutes.",
                fontSize = 12.sp,
                color = BitaidMuted,
            )
            if (!rec.error.isNullOrBlank()) {
                Text(rec.error, fontSize = 13.sp, color = BitaidRed)
            }
            if (rec.testResult.isNotBlank()) {
                Text(rec.testResult, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
            }
        }
        if (recFolders.isEmpty()) {
            Text("No local recordings yet.", fontSize = 13.sp, color = BitaidMuted)
        } else {
            recFolders.forEach { folder ->
                val mb = folder.totalBytes / (1024.0 * 1024.0)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(folder.name, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                        Text(
                            "${folder.segmentCount} clip(s) · %.1f MB".format(mb),
                            fontSize = 11.sp,
                            color = BitaidMuted,
                        )
                    }
                    if (folder.name.startsWith(com.bitaid.app.RecordingService.TEST_PREFIX + "_") &&
                        !(rec.active && rec.folderName == folder.name)
                    ) {
                        TextButton(onClick = { playRecFolder = folder.name }) {
                            Text("Play", fontSize = 12.sp, color = BitaidOrange, fontWeight = FontWeight.Bold)
                        }
                    }
                    OutlinedButton(
                        onClick = { deleteRecTarget = folder.name },
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, BitaidRed),
                    ) {
                        Text("Delete", fontSize = 12.sp, color = BitaidRed)
                    }
                }
            }
        }
    }

    // 7. Maps & Display
    val mapSummary = snap.offlineMap.installedRegionName ?: "No offline map"
    SettingsCategoryCard(
        title = "Maps & display",
        summary = "${form.appearance} · ${form.fiatCurrency} · $mapSummary",
        expanded = openCategory == "display",
        onToggle = { openCategory = if (openCategory == "display") "" else "display" },
    ) {
        Text("Appearance", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.fillMaxWidth()) {
            listOf("system" to "System", "light" to "Light", "dark" to "Dark").forEach { (code, label) ->
                val sel = form.appearance.equals(code, ignoreCase = true)
                OutlinedButton(
                    onClick = { onFormChange(form.copy(appearance = code)) },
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
        HorizontalDivider(color = BitaidBorder)
        Text("Display currency (approximate, protocol stays in sats)", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
        FlowRow(
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            FiatQuote.SUPPORTED_CURRENCIES.forEach { cur ->
                val sel = form.fiatCurrency.equals(cur, ignoreCase = true)
                OutlinedButton(
                    onClick = { onFormChange(form.copy(fiatCurrency = cur)) },
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.5.dp, if (sel) BitaidOrange else BitaidBorder),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = if (sel) BitaidOrange.copy(alpha = 0.14f) else Color.Transparent,
                    ),
                ) {
                    Text(cur, fontSize = 13.sp, color = BitaidDark, fontWeight = if (sel) FontWeight.Bold else FontWeight.Normal)
                }
            }
        }
        val quote = snap.fiatQuote
        val rateLine = if (quote != null) {
            val staleNote = if (quote.isStale()) " (${quote.ageLabel()})" else " (updated ${quote.timeLabel()})"
            val unsureNote = if (quote.unsure) " — sources differ >2%" else ""
            "1 BTC ≈ ${FiatQuote.formatMoney(quote.pricePerBtc, quote.currency)}$staleNote$unsureNote"
        } else {
            "No cached rate yet — fetched automatically over Tor while in foreground."
        }
        Text(rateLine, fontSize = 12.sp, color = BitaidMuted)
        HorizontalDivider(color = BitaidBorder)
        Text("Offline street maps (downloaded once over Tor; multiple regions stitch across borders)", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
        val ms = snap.offlineMap
        val installedIds = ms.installedMaps.mapTo(HashSet()) { it.id }
        if (ms.installedMaps.isNotEmpty()) {
            ms.installedMaps.forEach { m ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        "Installed: ${m.name}",
                        fontSize = 13.sp,
                        color = BitaidDark,
                        modifier = Modifier.weight(1f),
                    )
                    OutlinedButton(onClick = { onDeleteOfflineMap(m.id) }, shape = RoundedCornerShape(10.dp)) {
                        Text("Delete", color = BitaidRed)
                    }
                }
            }
        }
        val availableRegions = OfflineMapStore.REGIONS.filterNot { it.id in installedIds }
        if (availableRegions.isNotEmpty()) {
            if (ms.installedMaps.isNotEmpty()) {
                Text("Add another region (for border coverage):", fontSize = 12.sp, color = BitaidMuted)
            }
            availableRegions.forEach { reg ->
                OutlinedButton(
                    onClick = { onDownloadRegionMap(reg.id, reg.name, reg.defaultUrl, reg.sha256) },
                    enabled = ms.downloadingRegionId == null,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                    border = BorderStroke(1.dp, BitaidBorder),
                ) {
                    Text("Download ${reg.name} (~${reg.approxMb} MB over Tor)", color = BitaidDark, fontSize = 13.sp)
                }
            }
        }
        PlainField("Custom .onion .map URL (optional)", "Use a local or archivist mirror over Tor.", customMapUrl) {
            customMapUrl = it
        }
        PlainField("Expected SHA-256 (optional)", "64-hex digest.", customMapSha) {
            customMapSha = it
        }
        if (customMapUrl.isNotBlank()) {
            Button(
                onClick = { onDownloadRegionMap("custom", "Custom region", customMapUrl.trim(), customMapSha.trim()) },
                enabled = ms.downloadingRegionId == null,
                shape = RoundedCornerShape(12.dp),
                colors = ButtonDefaults.buttonColors(containerColor = BitaidDark, contentColor = BitaidBg),
            ) {
                Text("Download custom .map over Tor")
            }
        }
        if (!ms.error.isNullOrBlank()) {
            Text(ms.error, fontSize = 12.sp, color = BitaidRed)
        }
    }

    // 7. Advanced, Testnet & Diagnostics
    SettingsCategoryCard(
        title = "Advanced & diagnostics",
        summary = "Pool ${form.pool} · ${snap.passed} passed, ${snap.failed} failed",
        expanded = openCategory == "advanced",
        onToggle = { openCategory = if (openCategory == "advanced") "" else "advanced" },
    ) {
        PlainField("Pool name", "bitaid or tor1", form.pool) { onFormChange(form.copy(pool = it)) }
        PlainField("Amount scale (BITAID_SAT_SCALE)", "1 for local/custom signet, 100 for anchored.", form.satScale, KeyboardType.Number) {
            onFormChange(form.copy(satScale = it))
        }
        PlainField("Time scale (BITAID_TIME_SCALE)", "1 for 20 s signet, 30 for 10 min blocks.", form.timeScale, KeyboardType.Number) {
            onFormChange(form.copy(timeScale = it))
        }
        HorizontalDivider(color = BitaidBorder)
        RestrictedSeatsEditor(
            spec = form.callerSeatClass,
            logs = snap.logs,
            onChange = { onFormChange(form.copy(callerSeatClass = it)) },
        )
        HorizontalDivider(color = BitaidBorder)
        PlainField("Manual latitude", "Optional override", form.lat) { onFormChange(form.copy(lat = it)) }
        PlainField("Manual longitude", "Optional override", form.lon) { onFormChange(form.copy(lon = it)) }
        Text(
            text = "Manual coordinates disable automatic acceptance (manual accept still works).",
            fontSize = 11.sp,
            color = BitaidMuted,
        )
        HorizontalDivider(color = BitaidBorder)
        Button(
            onClick = onCopyReport,
            shape = RoundedCornerShape(12.dp),
            colors = ButtonDefaults.buttonColors(containerColor = BitaidDark, contentColor = BitaidBg),
        ) {
            Text("Copy diagnostic report")
        }
        if (snap.m4Metrics.isNotEmpty()) {
            Text("M4 measurements (cold start / screen-off / battery)", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = BitaidOrange)
            Text(
                text = snap.m4Metrics.takeLast(15).joinToString("\n"),
                fontFamily = FontFamily.Monospace,
                fontSize = 10.sp,
                color = BitaidDark,
            )
            HorizontalDivider(color = BitaidBorder)
        }
        if (snap.checks.isNotEmpty()) {
            Text(
                text = snap.checks.takeLast(30).joinToString("\n") { c ->
                    val tag = if (c.ok) "PASS" else "FAIL"
                    val tail = if (c.detail.isNotBlank()) " (${c.detail})" else ""
                    "[$tag] ${c.what}$tail"
                },
                fontFamily = FontFamily.Monospace,
                fontSize = 11.sp,
                color = BitaidDark,
            )
        }
        if (snap.logs.isNotEmpty()) {
            HorizontalDivider(color = BitaidBorder)
            Text(
                text = snap.logs.takeLast(30).joinToString("\n"),
                fontFamily = FontFamily.Monospace,
                fontSize = 10.sp,
                color = BitaidMuted,
            )
        }
    }

    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceEvenly,
    ) {
        TextButton(onClick = onOpenPermissions) {
            Text("Permissions checklist", color = BitaidOrange, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
        }
        TextButton(onClick = onRunOnboardingAgain) {
            Text("Run setup again", color = BitaidMuted, fontSize = 13.sp)
        }
    }
}

/** Shown on the caller tab whenever a restricted seat bar is on, so the delay is never a surprise. */
@Composable
private fun SeatBarDelayBanner(spec: String) {
    val parts = spec.split(":")
    val what = if (parts.size >= 3) {
        val bond = parts[1].toLongOrNull() ?: 0L
        val labor = parts[2].toLongOrNull() ?: 0L
        listOfNotNull(
            if (bond > 0) "bond of at least ${"%,d".format(bond)} sats" else null,
            if (labor > 0) "labor score of at least $labor" else null,
        ).joinToString(" and ")
    } else ""
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = BitaidOrange.copy(alpha = 0.14f),
        border = BorderStroke(1.dp, BitaidOrange),
    ) {
        Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text("Restricted seats are on", fontSize = 14.sp, fontWeight = FontWeight.Bold, color = BitaidDark)
            Text(
                text = "${parts.firstOrNull() ?: "1"} seat(s) wait for a responder with a $what. " +
                    "Seating can wait up to 5 seconds longer while that happens, and in most areas " +
                    "the bar is never met. Responders still set off as soon as they accept. " +
                    "Turn it off in Settings › Advanced if you don't need it.",
                fontSize = 12.sp,
                color = BitaidDark,
            )
        }
    }
}

/**
 * Advanced, off by default and folded away: one restricted seat class (§5.2). The warning comes
 * first and the fields stay disabled until the caller acknowledges the delay, so the setting never
 * reads as a recommendation. The node enforces the open-seat cap and refuses a bad class.
 */
@Composable
private fun RestrictedSeatsEditor(spec: String, logs: List<String>, onChange: (String) -> Unit) {
    var open by remember { mutableStateOf(false) }
    val parts = spec.split(":")
    val on = spec.isNotBlank()
    var ack by remember { mutableStateOf(on) }
    var seats by remember { mutableStateOf(if (on) parts.getOrElse(0) { "1" } else "1") }
    var bond by remember { mutableStateOf(if (on) parts.getOrElse(1) { "" } else "") }
    var labor by remember { mutableStateOf(if (on) parts.getOrElse(2) { "0" } else "0") }
    val estimate = logs.lastOrNull { it.contains("observed roster keys match") || it.contains("estimate availability") }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { open = !open },
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text("Restricted seats (not recommended)", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
            Text(if (on) "On: $spec" else "Off: every seat open to all qualified responders", fontSize = 11.sp, color = BitaidMuted)
        }
        Text(if (open) "▴" else "▾", color = BitaidMuted)
    }
    if (!open) return

    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
            text = "Reserves some seats for responders with a larger bond or a higher labor score. " +
                "While the network is young these bars almost never fill. Each unmet bar holds " +
                "seating for up to 5 seconds before the seat opens to everyone. At least one seat " +
                "always stays open. Only use this if your insurer asks for it.",
            fontSize = 12.sp,
            color = BitaidDark,
        )
        Row(verticalAlignment = Alignment.CenterVertically) {
            Checkbox(checked = ack, onCheckedChange = { ack = it; if (!it) onChange("") })
            Text("I understand this can delay seating and may rarely fill", fontSize = 12.sp, color = BitaidDark)
        }
        if (ack) {
            PlainField("Restricted seats", "How many seats carry the bar. The node keeps at least one open.", seats, KeyboardType.Number) { seats = it.filter(Char::isDigit).take(2) }
            PlainField("Minimum personal bond (sats)", "Above the ordinary minimum, or 0 for no bond bar.", bond, KeyboardType.Number) { bond = it.filter(Char::isDigit).take(15) }
            PlainField("Minimum labor score", "0 for no labor bar.", labor, KeyboardType.Number) { labor = it.filter(Char::isDigit).take(9) }
            val b = bond.toLongOrNull() ?: 0L
            val l = labor.toLongOrNull() ?: 0L
            val n = seats.toIntOrNull() ?: 0
            val valid = n in 1..99 && (b > 0 || l > 0)
            if (!valid) {
                Text("Set at least one seat and at least one bar.", fontSize = 11.sp, color = BitaidRed)
            }
            Text(
                text = estimate ?: "A local estimate of how many responders nearby meet this bar appears here after you arm the caller.",
                fontSize = 11.sp,
                color = BitaidMuted,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = { onChange("$n:$b:$l") },
                    enabled = valid,
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = BitaidDark, contentColor = BitaidBg),
                ) { Text("Save bar") }
                if (on) {
                    OutlinedButton(onClick = { onChange(""); ack = false }, shape = RoundedCornerShape(12.dp)) {
                        Text("Turn off", color = BitaidDark)
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingsCategoryCard(
    title: String,
    summary: String,
    expanded: Boolean,
    onToggle: () -> Unit,
    content: @Composable () -> Unit,
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        color = BitaidCard,
        border = BorderStroke(if (expanded) 1.5.dp else 1.dp, if (expanded) BitaidOrange else BitaidBorder),
    ) {
        Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .clickable(onClick = onToggle),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(title, fontSize = 15.sp, fontWeight = FontWeight.Bold, color = BitaidDark)
                    Text(summary, fontSize = 12.sp, color = BitaidMuted)
                }
                Text(
                    text = if (expanded) "▴" else "▾",
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Bold,
                    color = if (expanded) BitaidOrange else BitaidMuted,
                )
            }
            if (expanded) {
                HorizontalDivider(color = BitaidBorder)
                content()
            }
        }
    }
}

@Composable
private fun PlainField(
    label: String,
    help: String,
    value: String,
    keyboardType: KeyboardType = KeyboardType.Text,
    onValueChange: (String) -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Text(label, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
        Text(help, fontSize = 11.sp, color = BitaidMuted)
        OutlinedTextField(
            value = value,
            onValueChange = onValueChange,
            singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = keyboardType),
            modifier = Modifier.fillMaxWidth(),
        )
    }
}

private fun encodeQrBitmap(content: String, sizePx: Int): Bitmap? {
    return try {
        val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, sizePx, sizePx)
        val bmp = Bitmap.createBitmap(sizePx, sizePx, Bitmap.Config.ARGB_8888)
        for (y in 0 until sizePx) {
            for (x in 0 until sizePx) {
                bmp.setPixel(x, y, if (matrix[x, y]) AndroidColor.BLACK else AndroidColor.WHITE)
            }
        }
        bmp
    } catch (_: Exception) {
        null
    }
}

@Composable
private fun VendorBackgroundWarningBanner() {
    val ctx = LocalContext.current
    val mfr = remember { android.os.Build.MANUFACTURER.orEmpty().lowercase() }
    val vendorLabel = remember(mfr) {
        when {
            mfr.contains("xiaomi") || mfr.contains("redmi") || mfr.contains("poco") -> "Xiaomi / MIUI"
            mfr.contains("samsung") -> "Samsung"
            mfr.contains("huawei") || mfr.contains("honor") -> "Huawei / Honor"
            mfr.contains("oppo") || mfr.contains("realme") || mfr.contains("oneplus") -> "Oppo / OnePlus"
            else -> null
        }
    } ?: return

    val prefs = remember(ctx) {
        ctx.getSharedPreferences("bitaid_ui_prefs", android.content.Context.MODE_PRIVATE)
    }
    var done by remember { mutableStateOf(prefs.getBoolean("vendor_bg_done", false)) }
    var showDialog by remember { mutableStateOf(false) }
    if (done) return

    Surface(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(14.dp))
            .clickable { showDialog = true },
        shape = RoundedCornerShape(14.dp),
        color = BitaidRed.copy(alpha = 0.14f),
        border = BorderStroke(1.5.dp, BitaidRed),
    ) {
        Text(
            text = "Background kill risk ($vendorLabel): tap to enable Autostart & No restrictions",
            color = BitaidRed,
            fontSize = 13.sp,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
        )
    }

    if (showDialog) {
        AlertDialog(
            onDismissRequest = { showDialog = false },
            title = { Text("Keep Bitaid alive on $vendorLabel", fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        "$vendorLabel kills background apps and cuts Tor links when the screen is off. Set these three items so alerts and SOS stay connected:",
                        fontSize = 13.sp,
                        color = BitaidDark,
                    )
                    Text("1. Autostart / Background launch: ON", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                    Text("2. Battery saver: No restrictions (Unrestricted)", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                    Text("3. Lock Bitaid in Recents (overview screen)", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                    OutlinedButton(
                        onClick = {
                            val candidates = when {
                                mfr.contains("xiaomi") || mfr.contains("redmi") || mfr.contains("poco") -> listOf(
                                    android.content.ComponentName("com.miui.securitycenter", "com.miui.permcenter.autostart.AutoStartManagementActivity"),
                                    android.content.ComponentName("com.miui.powerkeeper", "com.miui.powerkeeper.ui.HiddenAppsConfigActivity"),
                                )
                                mfr.contains("huawei") || mfr.contains("honor") -> listOf(
                                    android.content.ComponentName("com.huawei.systemmanager", "com.huawei.systemmanager.startupmgr.ui.StartupNormalAppListActivity"),
                                )
                                mfr.contains("oppo") || mfr.contains("realme") || mfr.contains("oneplus") -> listOf(
                                    android.content.ComponentName("com.coloros.safecenter", "com.coloros.safecenter.permission.startup.StartupAppListActivity"),
                                )
                                else -> emptyList()
                            }
                            var launched = false
                            for (cn in candidates) {
                                val ok = runCatching {
                                    ctx.startActivity(android.content.Intent().setComponent(cn).addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK))
                                }.isSuccess
                                if (ok) {
                                    launched = true
                                    break
                                }
                            }
                            if (!launched) {
                                runCatching {
                                    ctx.startActivity(
                                        android.content.Intent(
                                            AndroidSettings.ACTION_APPLICATION_DETAILS_SETTINGS,
                                            android.net.Uri.fromParts("package", ctx.packageName, null),
                                        ).addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK),
                                    )
                                }
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Text("Open $vendorLabel settings", fontWeight = FontWeight.SemiBold, color = BitaidDark)
                    }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        prefs.edit().putBoolean("vendor_bg_done", true).apply()
                        done = true
                        showDialog = false
                    },
                ) {
                    Text("I've done this", fontWeight = FontWeight.Bold, color = BitaidOrange)
                }
            },
            dismissButton = {
                TextButton(onClick = { showDialog = false }) {
                    Text("Later", color = BitaidMuted)
                }
            },
        )
    }
}
