package com.bitaid.app.ui

import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Color as AndroidColor
import android.provider.Settings as AndroidSettings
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
    val wallet: String = "w",
    val pool: String = "bitaid",
    val satScale: String = "1",
    val timeScale: String = "1",
    val lat: String = "",
    val lon: String = "",
    val autoAccept: Boolean = false,
    val autoAcceptAck: Boolean = false,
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
    onStartCaller: () -> Unit,
    onFingerprintSos: () -> Unit,
    onGestureTriggered: (String, Long) -> Unit,
    onGestureAbandoned: (String) -> Unit,
    onSendUpdate: (String, String) -> Unit,
    onCallStateEmergency: () -> Unit,
    onStopRecording: () -> Unit,
    onCancel: () -> Unit,
) {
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
        else -> {
            CallerSetupCard(
                deposit = form.callerDeposit,
                bounty = form.callerBounty,
                reward = form.callerReward,
                intervenerPct = form.callerIntervenerPct,
                fiatQuote = snap.fiatQuote,
                onChangeAmounts = onChangeOffer,
                onChangeIntervenerPct = onChangeIntervenerPct,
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

    // Fact-isolated per-seat state (Spec §9 & §11.5-11.8): each seat answers independent factual
    // questions (Q1 arrived, Q2 intervened, Q3 documented, Q4 conduct flag) rather than forcing a
    // mutually exclusive Intervened-vs-Documented binary. Both Q2 and Q3 can be true simultaneously.
    val arrivedList = remember(prompt.caseId, prompt.seats) {
        val raw = prefs.getString("arrived_${prompt.caseId}", null)
        val parts = raw?.split(",")
        mutableStateListOf<Boolean>().apply {
            for (i in 0 until prompt.seats) {
                add(parts?.getOrNull(i)?.toBooleanStrictOrNull() ?: true)
            }
        }
    }
    val intervenedList = remember(prompt.caseId, prompt.seats) {
        val raw = prefs.getString("intervened_${prompt.caseId}", null)
        val parts = raw?.split(",")
        mutableStateListOf<Boolean>().apply {
            for (i in 0 until prompt.seats) {
                add(parts?.getOrNull(i)?.toBooleanStrictOrNull() ?: (i == prompt.mySeat))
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
    val conductFlagList = remember(prompt.caseId, prompt.seats) {
        val raw = prefs.getString("conduct_${prompt.caseId}", null)
        val parts = raw?.split(",")
        mutableStateListOf<Boolean>().apply {
            for (i in 0 until prompt.seats) {
                add(parts?.getOrNull(i)?.toBooleanStrictOrNull() ?: false)
            }
        }
    }
    var actsNotes by remember(prompt.caseId) {
        mutableStateOf(prefs.getString("notes_${prompt.caseId}", "").orEmpty())
    }
    var achieved by remember(prompt.caseId) {
        mutableStateOf(prefs.getBoolean("achieved_${prompt.caseId}", true))
    }
    // Q5: genuine emergency (true by default). `misuse = !genuineEmergency` asks to seize caller
    // deposit for prank/fabricated alerts — strictly isolated from responder conduct flags (Q4).
    var genuineEmergency by remember(prompt.caseId) {
        mutableStateOf(!prefs.getBoolean("misuse_${prompt.caseId}", false))
    }

    fun derivedClassFor(seatIdx: Int): String {
        val arrived = arrivedList.getOrNull(seatIdx) ?: false
        if (!arrived) return "N"
        val intervened = intervenedList.getOrNull(seatIdx) ?: false
        val documented = documentedList.getOrNull(seatIdx) ?: false
        return when {
            intervened -> "I" // Intervened (alone or with Documentation) earns Intervener tier
            documented -> "D"
            else -> "P" // Present on scene (Q1), no credited act (Q2/Q3 false): no pay, never no-show
        }
    }

    fun derivedLabelFor(seatIdx: Int): String {
        val arrived = arrivedList.getOrNull(seatIdx) ?: false
        if (!arrived) return "Absent (N) — not on scene, no share"
        val intervened = intervenedList.getOrNull(seatIdx) ?: false
        val documented = documentedList.getOrNull(seatIdx) ?: false
        return when {
            intervened && documented -> "Intervened + Documented → Intervener tier (I)"
            intervened -> "Intervener (I) — direct assistance share"
            documented -> "Documenter (D) — documentation share"
            else -> "Present only (P) — on scene, no pay & no penalty"
        }
    }

    fun saveDraft() {
        prefs.edit()
            .putString("arrived_${prompt.caseId}", arrivedList.joinToString(","))
            .putString("intervened_${prompt.caseId}", intervenedList.joinToString(","))
            .putString("documented_${prompt.caseId}", documentedList.joinToString(","))
            .putString("conduct_${prompt.caseId}", conductFlagList.joinToString(","))
            .putString("notes_${prompt.caseId}", actsNotes)
            .putBoolean("achieved_${prompt.caseId}", achieved)
            .putBoolean("misuse_${prompt.caseId}", !genuineEmergency)
            .apply()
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
                            "Editable local draft — each fact below drives settlement deterministically"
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
                Text(
                    text = "Part 1 — Facts per responder (independent Yes/No checks; a responder can both intervene and document)",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = BitaidMuted,
                )
                for (i in 0 until prompt.seats) {
                    val arrived = arrivedList.getOrNull(i) ?: false
                    val intervened = intervenedList.getOrNull(i) ?: false
                    val documented = documentedList.getOrNull(i) ?: false
                    val conductFlag = conductFlagList.getOrNull(i) ?: false
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(14.dp),
                        color = BitaidBg,
                        border = BorderStroke(1.dp, BitaidBorder),
                    ) {
                        Column(
                            modifier = Modifier.padding(12.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Text(
                                text = if (i == prompt.mySeat) "Seat ${i + 1} (you)" else "Seat ${i + 1}",
                                fontSize = 14.sp,
                                fontWeight = FontWeight.Bold,
                                color = BitaidDark,
                            )
                            // Q1: Arrived on scene?
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.SpaceBetween,
                            ) {
                                Text("Q1. Arrived on scene?", fontSize = 13.sp, color = BitaidDark, modifier = Modifier.weight(1f))
                                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    listOf(true to "Yes", false to "No").forEach { (valBool, lbl) ->
                                        val sel = arrived == valBool
                                        OutlinedButton(
                                            onClick = {
                                                arrivedList[i] = valBool
                                                if (!valBool) {
                                                    intervenedList[i] = false
                                                    documentedList[i] = false
                                                    conductFlagList[i] = false
                                                }
                                                saveDraft()
                                            },
                                            shape = RoundedCornerShape(8.dp),
                                            border = BorderStroke(1.5.dp, if (sel) BitaidOrange else BitaidBorder),
                                            colors = ButtonDefaults.outlinedButtonColors(
                                                containerColor = if (sel) BitaidOrange.copy(alpha = 0.14f) else Color.Transparent,
                                            ),
                                        ) {
                                            Text(lbl, fontSize = 12.sp, color = BitaidDark, fontWeight = if (sel) FontWeight.Bold else FontWeight.Normal)
                                        }
                                    }
                                }
                            }
                            if (arrived) {
                                // Q2: Direct intervention (independent of Q3)
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Checkbox(
                                        checked = intervened,
                                        onCheckedChange = {
                                            intervenedList[i] = it
                                            saveDraft()
                                        },
                                    )
                                    Column {
                                        Text("Q2. Directly intervened to help or protect caller", fontSize = 13.sp, color = BitaidDark)
                                        Text("Physical aid, de-escalation, medical care, or extraction", fontSize = 11.sp, color = BitaidMuted)
                                    }
                                }
                                // Q3: Documentation (independent of Q2 — both can be checked!)
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Checkbox(
                                        checked = documented,
                                        onCheckedChange = {
                                            documentedList[i] = it
                                            saveDraft()
                                        },
                                    )
                                    Column {
                                        Text("Q3. Documented the incident", fontSize = 13.sp, color = BitaidDark)
                                        Text("Recorded video/audio evidence or witness account", fontSize = 11.sp, color = BitaidMuted)
                                    }
                                }
                                // Q4: Responder conduct check (isolated from caller misuse!)
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Checkbox(
                                        checked = conductFlag,
                                        onCheckedChange = {
                                            conductFlagList[i] = it
                                            saveDraft()
                                        },
                                    )
                                    Column {
                                        Text("Q4. Flag excessive force or misconduct by this seat", fontSize = 13.sp, color = if (conductFlag) BitaidRed else BitaidDark)
                                        Text("Note timestamp & clip below for panel review (§11.6)", fontSize = 11.sp, color = BitaidMuted)
                                    }
                                }
                            }
                            // Derived deterministic classification badge
                            Text(
                                text = "Result: ${derivedLabelFor(i)}",
                                fontSize = 11.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = if (arrived) BitaidOrange else BitaidMuted,
                            )
                        }
                    }
                }

                HorizontalDivider(color = BitaidBorder)
                Text(
                    text = "Part 2 — Case-level facts",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = BitaidMuted,
                )

                // Q5: Caller legitimacy (strictly separate from responder force/conduct!)
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Q5. Was this a genuine emergency?", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                        Text(
                            if (genuineEmergency) "Caller acted in good faith"
                            else "Flags caller misuse (prank/fabricated — asks to seize caller deposit)",
                            fontSize = 11.sp,
                            color = if (genuineEmergency) BitaidMuted else BitaidRed,
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf(true to "Genuine", false to "Misuse").forEach { (valBool, lbl) ->
                            val sel = genuineEmergency == valBool
                            val accent = if (valBool) BitaidStatusGreen else BitaidRed
                            OutlinedButton(
                                onClick = {
                                    genuineEmergency = valBool
                                    saveDraft()
                                },
                                shape = RoundedCornerShape(8.dp),
                                border = BorderStroke(1.5.dp, if (sel) accent else BitaidBorder),
                                colors = ButtonDefaults.outlinedButtonColors(
                                    containerColor = if (sel) accent.copy(alpha = 0.14f) else Color.Transparent,
                                ),
                            ) {
                                Text(lbl, fontSize = 12.sp, color = if (sel) accent else BitaidDark, fontWeight = if (sel) FontWeight.Bold else FontWeight.Normal)
                            }
                        }
                    }
                }

                // Q6: Outcome achieved
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("Q6. Was the emergency resolved?", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                        Text(
                            if (achieved) "Caller brought to safety (full reward)"
                            else "Unresolved / good-faith attempt only",
                            fontSize = 11.sp,
                            color = BitaidMuted,
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        listOf(true to "Resolved", false to "Attempt").forEach { (valBool, lbl) ->
                            val sel = achieved == valBool
                            OutlinedButton(
                                onClick = {
                                    achieved = valBool
                                    saveDraft()
                                },
                                shape = RoundedCornerShape(8.dp),
                                border = BorderStroke(1.5.dp, if (sel) BitaidOrange else BitaidBorder),
                                colors = ButtonDefaults.outlinedButtonColors(
                                    containerColor = if (sel) BitaidOrange.copy(alpha = 0.14f) else Color.Transparent,
                                ),
                            ) {
                                Text(lbl, fontSize = 12.sp, color = BitaidDark, fontWeight = if (sel) FontWeight.Bold else FontWeight.Normal)
                            }
                        }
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
                val summaryLine = buildString {
                    append(derivedClasses.mapIndexed { i, c -> "S${i + 1}:$c" }.joinToString(" · "))
                    append(" · ")
                    append(if (achieved) "Resolved" else "Attempt")
                    append(" · ")
                    append(if (genuineEmergency) "Genuine" else "Caller misuse")
                }
                Text(
                    text = "Deterministic summary: $summaryLine",
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    color = BitaidMuted,
                )

                Button(
                    onClick = {
                        prefs.edit()
                            .remove("arrived_${prompt.caseId}")
                            .remove("intervened_${prompt.caseId}")
                            .remove("documented_${prompt.caseId}")
                            .remove("conduct_${prompt.caseId}")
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
                    colors = ButtonDefaults.buttonColors(containerColor = BitaidDark, contentColor = BitaidBg),
                ) {
                    Text("Submit report", fontWeight = FontWeight.SemiBold)
                }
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
    val recFolders = remember(recTick, openCategory, snap.recording.segmentsCompleted) {
        com.bitaid.app.RecordingService.listFolders(ctx)
    }
    var deleteRecTarget by remember { mutableStateOf<String?>(null) }
    var deleteRecPin by remember { mutableStateOf("") }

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
    SettingsCategoryCard(
        title = "Responder & auto-accept",
        summary = "${if (form.autoAccept) "Auto ON" else "Auto off"} · ${form.travelMode} · ${form.reachM} m",
        expanded = openCategory == "responder",
        onToggle = { openCategory = if (openCategory == "responder") "" else "responder" },
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text("Accept automatically", fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
            Switch(
                checked = form.autoAccept,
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
            "Saved locally on this phone only (60 s segments + SHA-256 manifest.json). Never uploaded automatically.",
            fontSize = 12.sp,
            color = BitaidMuted,
        )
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
