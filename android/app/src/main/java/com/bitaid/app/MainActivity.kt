package com.bitaid.app

import android.Manifest
import android.app.NotificationManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.StatFs
import android.os.SystemClock
import android.provider.ContactsContract
import android.provider.Settings
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.graphics.toArgb
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.core.location.LocationManagerCompat
import androidx.core.view.WindowInsetsControllerCompat
import com.bitaid.app.ui.AppFormState
import com.bitaid.app.ui.BitaidTheme
import com.bitaid.app.ui.DarkBitaidPalette
import com.bitaid.app.ui.LightBitaidPalette
import com.bitaid.app.ui.MainAppScaffold
import com.bitaid.app.ui.PairByQrScreen
import com.bitaid.app.ui.PermissionChecklistState
import com.bitaid.app.ui.PermissionsChecklistScreen
import com.bitaid.app.ui.ResponderEquipmentCheckScreen
import com.bitaid.app.ui.RoleChoiceScreen
import com.bitaid.app.ui.SignerModeScreen
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import org.json.JSONArray
import java.util.concurrent.atomic.AtomicBoolean

/**
 * M4 Android shell around `bitaid-node` + `bitaid-tor`, built in Jetpack Compose matching
 * the the design canvas screens (`.dc.html` files under `design/`) visual language (`#F7931A`, `#19191C`, `#F5F4F1`).
 */
class MainActivity : AppCompatActivity() {

    private var secretStore: KeystoreSecretStore? = null
    private val mainHandler = Handler(Looper.getMainLooper())

    private var formState by mutableStateOf(AppFormState())
    private var rpcStoredState by mutableStateOf(false)
    private var phonePubkeyHex by mutableStateOf("")
    private var phonePaired by mutableStateOf(false)
    private var pairingInProgress by mutableStateOf(false)
    private var pairingError by mutableStateOf<String?>(null)
    private var onboardingStep by mutableStateOf(STEP_MAIN)
    private var selectedRole by mutableStateOf(MODE_RESPONDER)
    private var activeTab by mutableStateOf(MODE_RESPONDER)
    private var permTick by mutableIntStateOf(0)
    private var resumeTick by mutableIntStateOf(0)
    private var pendingSosCountdown by mutableStateOf<Pair<String, Long>?>(null)
    private var mapCenter by mutableStateOf<Pair<Double, Double>?>(null)
    private var navPrivacyAck by mutableStateOf(false)
    private var showPermissionsSheet by mutableStateOf(false)
    private var showSignerMode by mutableStateOf(false)
    private var bioPromptActive = false
    private var abandonedSosAttempts = 0

    private val qrLauncher = registerForActivityResult(ScanContract()) { result ->
        val raw = result.contents?.trim().orEmpty()
        if (raw.isNotEmpty()) {
            applyLightConfigText(raw)
        }
    }

    private val contactPickerLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        val uri = result.data?.data ?: return@registerForActivityResult
        runCatching {
            val proj = arrayOf(
                ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME,
                ContactsContract.CommonDataKinds.Phone.NUMBER,
            )
            contentResolver.query(uri, proj, null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    val label = c.getString(0).orEmpty().trim()
                    val num = c.getString(1).orEmpty().trim()
                    if (num.isNotEmpty()) {
                        formState = formState.copy(
                            stateEmergencyEnabled = true,
                            stateEmergencyNumber = num,
                            stateEmergencyLabel = label,
                        )
                        savePrefs()
                        Toast.makeText(this, "Emergency number set: $num", Toast.LENGTH_SHORT).show()
                    }
                }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        BitaidState.initDiagLog(filesDir)
        BitaidState.markT0()
        // Allow full-screen emergency alerts to wake a locked phone (Android 8.1+).
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
            setShowWhenLocked(true)
            setTurnScreenOn(true)
        }
        try {
            secretStore = KeystoreSecretStore(applicationContext)
        } catch (e: Exception) {
            BitaidState.update {
                it.copy(
                    status = ServiceStatus.FAULT,
                    statusDetail = "The secure store cannot be opened: ${e.message}",
                )
            }
        }
        loadPrefs()
        refreshPhonePubkey()
        OfflineMapStore.refreshInstalled(this)
        FiatPriceStore.loadCached(this, formState.fiatCurrency)?.let { cached ->
            BitaidState.update { it.copy(fiatQuote = cached) }
        }
        handleSosIntent(intent)

        setContent {
            val systemDark = isSystemInDarkTheme()
            val isDark = when (formState.appearance.lowercase()) {
                "dark" -> true
                "light" -> false
                else -> systemDark
            }
            SideEffect {
                val bgArgb = (if (isDark) DarkBitaidPalette.bg else LightBitaidPalette.bg).toArgb()
                window.statusBarColor = bgArgb
                window.navigationBarColor = (if (isDark) DarkBitaidPalette.card else LightBitaidPalette.card).toArgb()
                WindowInsetsControllerCompat(window, window.decorView).apply {
                    isAppearanceLightStatusBars = !isDark
                    isAppearanceLightNavigationBars = !isDark
                }
            }
            BitaidTheme(darkTheme = isDark) {
                var snap by remember { mutableStateOf(BitaidState.snapshot) }
                DisposableEffect(Unit) {
                    val listener: (AppSnapshot) -> Unit = { next ->
                        runOnUiThread { snap = next }
                    }
                    BitaidState.addListener(listener)
                    onDispose { BitaidState.removeListener(listener) }
                }

                // Re-read permission/storage state when permTick increments
                val _tick = permTick
                val hasCamHw = packageManager.hasSystemFeature(PackageManager.FEATURE_CAMERA_ANY)
                val hasCamPerm = ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
                val hasMicPerm = ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED
                val hasFineLoc = ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
                val hasCoarseLoc = ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED
                val needsPreciseLoc = hasCoarseLoc && !hasFineLoc
                val freeMb = freeStorageMb()
                val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
                val needsBattery = !pm.isIgnoringBatteryOptimizations(packageName)
                val permState = buildPermissionChecklistState(
                    hasFineLoc = hasFineLoc,
                    hasCamPerm = hasCamPerm,
                    hasMicPerm = hasMicPerm,
                    hasBattery = !needsBattery,
                )

                // Single-shot map position when opening Responder Home (no continuous background tracking)
                LaunchedEffect(onboardingStep, activeTab) {
                    if (onboardingStep == STEP_MAIN && activeTab == MODE_RESPONDER && mapCenter == null) {
                        locateMapOnce()
                    }
                }

                // Auto-arm BiometricPrompt whenever Caller Home is ready in the foreground.
                LaunchedEffect(onboardingStep, activeTab, snap.status, resumeTick) {
                    if (onboardingStep == STEP_MAIN &&
                        activeTab == MODE_CALLER &&
                        snap.status == ServiceStatus.CALLER_READY &&
                        !snap.callerSending &&
                        pendingSosCountdown == null &&
                        !bioPromptActive
                    ) {
                        triggerFingerprintSos(auto = true)
                    }
                }

                // Keep a live GPS fix while SOS is ready, so the press sends the latest position at once
                // instead of waiting for a fresh fix.
                LaunchedEffect(onboardingStep, activeTab, snap.status, resumeTick) {
                    if (onboardingStep == STEP_MAIN &&
                        activeTab == MODE_CALLER &&
                        (snap.status == ServiceStatus.CALLER_READY || snap.status == ServiceStatus.CONNECTING ||
                            snap.status == ServiceStatus.BOOTSTRAPPING_TOR)
                    ) {
                        startCallerGpsWarm()
                    } else {
                        stopCallerGpsWarm()
                    }
                }

                when (onboardingStep) {
                    STEP_ROLE -> RoleChoiceScreen(
                        selectedRole = selectedRole,
                        onSelectRole = { selectedRole = it },
                        onContinue = {
                            activeTab = selectedRole
                            onboardingStep = STEP_PAIR
                        },
                    )
                    STEP_PAIR -> PairByQrScreen(
                        hasCameraPermission = hasCamPerm,
                        hasPeer = formState.peer.isNotBlank(),
                        hasCoreKey = formState.coreKey.isNotBlank(),
                        hasTipSources = formState.tipSources.isNotBlank(),
                        hasAnchor = formState.anchor.isNotBlank(),
                        hasWallet = rpcStoredState,
                        phonePaired = phonePaired,
                        pairingInProgress = pairingInProgress,
                        pairingError = pairingError,
                        phonePubkeyHex = phonePubkeyHex,
                        form = formState,
                        onFormChange = { formState = it },
                        onCopyPhonePubkey = { copyPhonePubkeyToClipboard() },
                        onBack = { onboardingStep = STEP_ROLE },
                        onRequestCameraPermission = { requestCameraPermission() },
                        onQrScanned = { raw -> applyLightConfigText(raw) },
                        onPasteClipboard = { pasteLightConfigFromClipboard() },
                        onManualSaveAndPair = { walletUrl, pairTok ->
                            if (walletUrl.isNotBlank()) {
                                secretStore?.putRpcUrl(walletUrl)
                                refreshRpcStatus()
                            }
                            savePrefs()
                            if (formState.peer.isNotBlank() && formState.coreKey.isNotBlank() && pairTok.isNotBlank()) {
                                startAutoPairing(formState.peer.trim(), formState.coreKey.trim(), pairTok.trim())
                            } else {
                                Toast.makeText(this, "Saved home-node details", Toast.LENGTH_SHORT).show()
                            }
                        },
                        onContinue = {
                            onboardingStep = STEP_PERMS
                        },
                        onSkipPairingContinue = {
                            onboardingStep = STEP_PERMS
                        },
                    )
                    STEP_PERMS -> PermissionsChecklistScreen(
                        state = permState,
                        isOnboarding = true,
                        onRequestFineLocation = { requestFineLocationPermission() },
                        onRequestBackgroundLocation = { requestBackgroundLocationPermission() },
                        onRequestNotifications = { requestNotificationsPermission() },
                        onRequestMicrophone = { requestSinglePermission(Manifest.permission.RECORD_AUDIO, 204) },
                        onRequestCamera = { requestSinglePermission(Manifest.permission.CAMERA, 205) },
                        onRequestBatteryExemption = { requestBatteryExemption() },
                        onOpenFullScreenIntentSettings = { openFullScreenIntentSettings() },
                        onOpenAlertChannelDndSettings = { openAlertChannelSettings() },
                        onOpenAppInfo = { openAppSettings() },
                        onBack = { onboardingStep = STEP_PAIR },
                        onContinue = {
                            if (selectedRole == MODE_RESPONDER) {
                                onboardingStep = STEP_EQUIP
                            } else {
                                completeOnboarding(goToTab = MODE_CALLER)
                            }
                        },
                    )
                    STEP_EQUIP -> ResponderEquipmentCheckScreen(
                        hasCameraHardware = hasCamHw,
                        hasCameraPermission = hasCamPerm,
                        hasMicPermission = hasMicPerm,
                        freeStorageMb = freeMb,
                        onBack = { onboardingStep = STEP_PERMS },
                        onRequestPermissions = { requestEquipmentPermissions() },
                        onContinue = { completeOnboarding(goToTab = MODE_RESPONDER) },
                    )
                    else -> if (showSignerMode) {
                        SignerModeScreen(
                            secretStore = secretStore,
                            onBack = { showSignerMode = false },
                        )
                    } else if (showPermissionsSheet) {
                        PermissionsChecklistScreen(
                            state = permState,
                            isOnboarding = false,
                            onRequestFineLocation = { requestFineLocationPermission() },
                            onRequestBackgroundLocation = { requestBackgroundLocationPermission() },
                            onRequestNotifications = { requestNotificationsPermission() },
                            onRequestMicrophone = { requestSinglePermission(Manifest.permission.RECORD_AUDIO, 204) },
                            onRequestCamera = { requestSinglePermission(Manifest.permission.CAMERA, 205) },
                            onRequestBatteryExemption = { requestBatteryExemption() },
                            onOpenFullScreenIntentSettings = { openFullScreenIntentSettings() },
                            onOpenAlertChannelDndSettings = { openAlertChannelSettings() },
                            onOpenAppInfo = { openAppSettings() },
                            onBack = { showPermissionsSheet = false },
                            onContinue = { showPermissionsSheet = false },
                        )
                    } else MainAppScaffold(
                        selectedRole = selectedRole,
                        onSwitchRole = { role ->
                            selectedRole = role
                            activeTab = role
                            if (role == MODE_CALLER) {
                                FiatPriceStore.maybeRefreshForeground(
                                    context = this,
                                    currency = formState.fiatCurrency,
                                    inEmergency = inEmergencyNow(),
                                )
                            }
                            savePrefs()
                        },
                        activeTab = activeTab,
                        onSelectTab = { tab ->
                            activeTab = tab
                            if (tab == MODE_CALLER) {
                                FiatPriceStore.maybeRefreshForeground(
                                    context = this,
                                    currency = formState.fiatCurrency,
                                    inEmergency = inEmergencyNow(),
                                )
                            }
                            savePrefs()
                        },
                        snap = snap,
                        form = formState,
                        onFormChange = { next ->
                            val curChanged = !next.fiatCurrency.equals(formState.fiatCurrency, ignoreCase = true)
                            val nameChanged = next.name.trim() != formState.name.trim()
                            val peerOrKeyChanged = next.peer.trim() != formState.peer.trim() ||
                                next.coreKey.trim() != formState.coreKey.trim() ||
                                nameChanged
                            val normalizedNext = if (next.twofaPubkeyHex.trim().isNotBlank() && next.autoAccept) {
                                next.copy(autoAccept = false)
                            } else {
                                next
                            }
                            val autoChanged = normalizedNext.autoAccept != formState.autoAccept ||
                                normalizedNext.maxDistanceM != formState.maxDistanceM ||
                                normalizedNext.minDeposit != formState.minDeposit ||
                                normalizedNext.minReward != formState.minReward ||
                                normalizedNext.minBounty != formState.minBounty ||
                                normalizedNext.twofaPubkeyHex != formState.twofaPubkeyHex
                            formState = normalizedNext
                            if (peerOrKeyChanged && phonePaired) {
                                phonePaired = false
                                Toast.makeText(
                                    this,
                                    "Home node or phone name changed — please re-pair this phone",
                                    Toast.LENGTH_LONG,
                                ).show()
                            }
                            savePrefs()
                            if (autoChanged && (snap.status == ServiceStatus.ON_DUTY || snap.status == ServiceStatus.CONNECTING || snap.status == ServiceStatus.BOOTSTRAPPING_TOR)) {
                                val effectiveAuto = normalizedNext.autoAccept && normalizedNext.twofaPubkeyHex.trim().isBlank()
                                NativeBridge.setAutoAccept(
                                    enabled = effectiveAuto,
                                    maxDistanceM = normalizedNext.maxDistanceM.trim().toLongOrNull() ?: 0L,
                                    minDeposit = normalizedNext.minDeposit.trim().toLongOrNull() ?: 0L,
                                    minReward = normalizedNext.minReward.trim().toLongOrNull() ?: 0L,
                                    minBounty = normalizedNext.minBounty.trim().toLongOrNull() ?: 1L,
                                )
                            }
                            if (nameChanged) {
                                refreshPhonePubkey()
                            }
                            if (curChanged) {
                                FiatPriceStore.clearForCurrencyChange(this)
                                FiatPriceStore.maybeRefreshForeground(
                                    context = this,
                                    currency = next.fiatCurrency,
                                    inEmergency = inEmergencyNow(),
                                    force = true,
                                )
                            }
                        },
                        rpcStored = rpcStoredState,
                        onSaveRpc = { url ->
                            secretStore?.putRpcUrl(url)
                            refreshRpcStatus()
                            Toast.makeText(this, "Wallet address saved (encrypted)", Toast.LENGTH_SHORT).show()
                        },
                        needsBatteryExemption = needsBattery,
                        onRequestBatteryExemption = { requestBatteryExemption() },
                        needsPreciseLocation = needsPreciseLoc,
                        onOpenLocationSettings = { openAppSettings() },
                        isDarkTheme = isDark,
                        onToggleQuickTheme = {
                            formState = formState.copy(appearance = if (isDark) "light" else "dark")
                            savePrefs()
                        },
                        mapCenter = mapCenter,
                        onLocate = { locateMapOnce(forceFresh = true) },
                        phonePubkeyHex = phonePubkeyHex,
                        phonePaired = phonePaired,
                        onOpenPairing = {
                            lastPairCheckMs = 0L
                            checkPairingStatus()
                            onboardingStep = STEP_PAIR
                        },
                        onCopyPhonePubkey = { copyPhonePubkeyToClipboard() },
                        onDownloadRegionMap = { id, name, url, sha ->
                            OfflineMapStore.startDownload(this, id, name, url, sha)
                        },
                        onDeleteOfflineMap = { regionId ->
                            OfflineMapStore.deleteInstalled(this, regionId)
                            Toast.makeText(this, "Offline map removed", Toast.LENGTH_SHORT).show()
                        },
                        onStartCaller = {
                            savePrefs()
                            startRoleService(BitaidService.ACTION_START_CALLER)
                        },
                        pendingCountdown = pendingSosCountdown,
                        onFingerprintSos = { triggerFingerprintSos(auto = false) },
                        onBeginSos = { kind, ms -> beginSos(kind, ms) },
                        onCancelSosCountdown = { kind ->
                            pendingSosCountdown = null
                            abandonedSosAttempts++
                            val line = "[telemetry] sos_abandoned kind=$kind-countdown count=$abandonedSosAttempts"
                            BitaidState.update { it.copy(logs = (it.logs + line).takeLast(200)) }
                        },
                        onRaiseAlert = { kind, ms ->
                            pendingSosCountdown = null
                            dispatchCallerAlert(kind, ms)
                        },
                        onGestureAbandoned = { kind ->
                            abandonedSosAttempts++
                            val line = "[telemetry] sos_abandoned kind=$kind count=$abandonedSosAttempts"
                            BitaidState.update { it.copy(logs = (it.logs + line).takeLast(200)) }
                        },
                        onSendCallerUpdate = { kind, body ->
                            NativeBridge.sendCallerUpdate(kind, body)
                        },
                        onPickEmergencyContact = { pickEmergencyContact() },
                        onCallStateEmergency = { dialStateEmergencyNumber() },
                        onStopRecording = { RecordingService.stop(this) },
                        onStopRole = { sendServiceAction(BitaidService.ACTION_STOP) },
                        onToggleDuty = { on ->
                            savePrefs()
                            if (on) {
                                startRoleService(BitaidService.ACTION_START_RESPONDER)
                            } else {
                                sendServiceAction(BitaidService.ACTION_STOP)
                            }
                        },
                        onAcceptAlert = { a ->
                            EmergencyAlarm.stop(this)
                            BitaidState.markAcceptedNow()
                            runCatching {
                                val reserved = PayoutAddressQueue(KeystoreSecretStore(applicationContext)).reserveForCase(a.caseId)
                                if (!reserved.isNullOrBlank()) {
                                    NativeBridge.setPayoutAddress(a.caseId, reserved)
                                }
                            }
                            NativeBridge.sendAccept(a.caseId)
                            BitaidState.update {
                                it.copy(
                                    alert = null,
                                    activeOffer = ActiveCaseOffer(
                                        caseId = a.caseId,
                                        deposit = a.deposit,
                                        bounty = a.bounty,
                                        reward = a.reward,
                                        intervenerPct = a.intervenerPct,
                                    ),
                                    status = ServiceStatus.ACTIVE_CASE,
                                    statusDetail = if (formState.twofaPubkeyHex.trim().isNotBlank()) {
                                        "Tap your 2FA device to sign Accept"
                                    } else {
                                        "Confirmed — joining case"
                                    },
                                )
                            }
                        },
                        onDeclineAlert = { a ->
                            EmergencyAlarm.stop(this)
                            NativeBridge.sendDecline(a.caseId)
                            BitaidState.update { it.copy(alert = null) }
                        },
                        navAppLabel = resolveNavAppLabel(),
                        navPrivacyAck = navPrivacyAck,
                        onConfirmNavPrivacy = {
                            navPrivacyAck = true
                            getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                                .putBoolean("nav_privacy_ack", true)
                                .apply()
                        },
                        onOpenMaps = { la, lo -> launchTurnByTurnNavigation(la, lo) },
                        onReleaseSeat = { caseId ->
                            NativeBridge.sendReleaseSeat(caseId, "released by responder")
                            Toast.makeText(this, "Seat released", Toast.LENGTH_SHORT).show()
                        },
                        onSubmitVote = { caseId, classes, achieved, misuse ->
                            val arr = JSONArray()
                            classes.forEach { arr.put(it) }
                            val ok = NativeBridge.sendVote(caseId, arr.toString(), achieved, misuse)
                            if (ok) {
                                BitaidState.update { it.copy(ballotDue = null) }
                            } else {
                                BitaidState.update {
                                    it.copy(logs = (it.logs + "[app] Vote not sent (invalid ballot)").takeLast(200))
                                }
                            }
                        },
                        onSilenceAlarm = { EmergencyAlarm.stop(this) },
                        onOpenPermissions = { showPermissionsSheet = true },
                        onScanQr = { launchQrScanner() },
                        onPasteConfig = { pasteLightConfigFromClipboard() },
                        onCopyReport = { copyLogsToClipboard() },
                        onRunOnboardingAgain = { onboardingStep = STEP_ROLE },
                        onOpenSignerMode = { showSignerMode = true },
                    )
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleSosIntent(intent)
    }

    private fun handleSosIntent(intent: Intent?) {
        if (intent == null) return
        if (intent.getBooleanExtra(EXTRA_OPEN_EMERGENCY, false)) {
            intent.removeExtra(EXTRA_OPEN_EMERGENCY)
            activeTab = "emergency"
            onboardingStep = STEP_MAIN
        }
        val lockSos = intent.getBooleanExtra(EXTRA_LOCKSCREEN_SOS, false)
        val triggerKind = intent.getStringExtra(EXTRA_SOS_TRIGGER_KIND).orEmpty()
        if (!lockSos && triggerKind.isBlank()) return
        // Consume extras so config changes or resumes never re-fire the same trigger.
        intent.removeExtra(EXTRA_LOCKSCREEN_SOS)
        intent.removeExtra(EXTRA_SOS_TRIGGER_KIND)
        selectedRole = MODE_CALLER
        activeTab = MODE_CALLER
        onboardingStep = STEP_MAIN
        // MainActivity is exported (launcher), so any app can start it with these extras. Only raise
        // an alert when the intent carries this process's secret token, which only BitaidService
        // (same process) can put there. A foreign trigger just opens the caller tab.
        val tokenOk = intent.getStringExtra(EXTRA_SOS_TOKEN) == SOS_TOKEN
        intent.removeExtra(EXTRA_SOS_TOKEN)
        if (triggerKind.isNotBlank() && !tokenOk) {
            BitaidState.update {
                it.copy(logs = (it.logs + "[sos] ignored a trigger from outside the app ($triggerKind)").takeLast(200))
            }
        }
        if (triggerKind.isNotBlank() && tokenOk) {
            val snap = BitaidState.snapshot
            if (snap.status == ServiceStatus.CALLER_READY && !snap.callerSending) {
                if (triggerKind == "lockscreen_notif") {
                    // One-tap lock-screen notification opens the visible 3 s Cancel countdown
                    // so pocket/child taps cannot silently raise a paid alert.
                    beginSos(triggerKind, 0L)
                } else {
                    dispatchCallerAlert(triggerKind, 0L)
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        permTick++
        resumeTick++
        BitaidState.checkHomeNodeStaleness()
        checkPairingStatus()
        FiatPriceStore.maybeRefreshForeground(
            context = this,
            currency = formState.fiatCurrency,
            inEmergency = inEmergencyNow(),
        )
    }

    override fun onStop() {
        stopCallerGpsWarm()
        savePrefs()
        if (BitaidState.snapshot.status == ServiceStatus.OFF_DUTY) {
            NativeBridge.setTorDormant(true)
        }
        super.onStop()
    }

    private fun inEmergencyNow(): Boolean {
        val s = BitaidState.snapshot
        return s.status == ServiceStatus.ACTIVE_CASE || s.alert != null
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        permTick++
    }

    private fun beginSos(triggerKind: String, touchToFireMs: Long) {
        if (pendingSosCountdown != null || BitaidState.snapshot.status == ServiceStatus.ACTIVE_CASE) {
            val line = "[telemetry] sos_repeat_ignored kind=$triggerKind"
            BitaidState.update { it.copy(logs = (it.logs + line).takeLast(200)) }
            return
        }
        pendingSosCountdown = triggerKind to touchToFireMs
    }

    private fun triggerFingerprintSos(auto: Boolean) {
        if (bioPromptActive || pendingSosCountdown != null || BitaidState.snapshot.status != ServiceStatus.CALLER_READY) {
            return
        }
        val t0 = System.currentTimeMillis()
        val bm = BiometricManager.from(this)
        val allowed = BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.BIOMETRIC_WEAK
        if (bm.canAuthenticate(allowed) != BiometricManager.BIOMETRIC_SUCCESS) {
            if (!auto) {
                Toast.makeText(this, "No fingerprint enrolled — use the gesture circle instead", Toast.LENGTH_LONG).show()
            }
            return
        }
        bioPromptActive = true
        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    bioPromptActive = false
                    val ms = (System.currentTimeMillis() - t0).coerceAtLeast(0L)
                    // Always route through CallerSendingOverlay (3 s Cancel countdown)
                    beginSos("fingerprint", ms)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    bioPromptActive = false
                    if (!auto) {
                        abandonedSosAttempts++
                        val line = "[telemetry] sos_abandoned kind=fingerprint count=$abandonedSosAttempts ($errString)"
                        BitaidState.update { it.copy(logs = (it.logs + line).takeLast(200)) }
                    }
                }
            },
        )
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Call for help")
            .setSubtitle("Touch the sensor to call for help")
            .setNegativeButtonText("Use gesture instead")
            .setAllowedAuthenticators(allowed)
            .build()
        prompt.authenticate(info)
    }

    private fun dispatchCallerAlert(triggerKind: String, touchToFireMs: Long) {
        // One press, one alert: a second trigger while this one is still getting a fix or sending
        // would raise a second alert.
        if (BitaidState.snapshot.callerSending) return
        BitaidState.update { it.copy(callerSending = true, keptRecordingNote = "", duressEntered = false) }
        val line = "[telemetry] sos_trigger=$triggerKind touch_to_fire_ms=$touchToFireMs abandoned_before=$abandonedSosAttempts"
        // 1. Start local dual-camera recording immediately while Activity is in foreground (Android 11+ FGS rule).
        RecordingService.start(this, BitaidState.snapshot.callerActiveCase.orEmpty())
        // 1b. Kick off continuous high-accuracy GPS in BitaidService so refined fixes stream live.
        runCatching {
            startService(Intent(this, BitaidService::class.java).apply {
                action = BitaidService.ACTION_CALLER_HIGH_RATE_GPS
            })
        }
        // 2. If user opted into calling state emergency services, open the dialer right away (never block on GPS wait).
        if (formState.stateEmergencyEnabled && formState.stateEmergencyNumber.isNotBlank()) {
            dialStateEmergencyNumber()
        }
        BitaidState.update {
            it.copy(
                statusDetail = "Sending alert and locking live GPS...",
                logs = (it.logs + line).takeLast(200),
            )
        }
        // Speed first: send immediately with the best fix available (fresh live fix or warm
        // network/passive fix), explicitly tagging age/accuracy if stale or rough so responders
        // know it is updating live. Never silently send a stale role-start position.
        val live = liveCallerFix()
        if (live != null) {
            val ageS = ((SystemClock.elapsedRealtimeNanos() - live.elapsedRealtimeNanos).coerceAtLeast(0L)) / 1_000_000_000L
            BitaidState.update {
                it.copy(logs = (it.logs + "[app] using live fix (${ageS}s old, ±${live.accuracy.toInt()} m)").takeLast(200))
            }
            NativeBridge.sendRaiseAlert(true, live.latitude, live.longitude)
            if (ageS > 120L || live.accuracy > 100f) {
                val ageLabel = if (ageS >= 3600L) "${ageS / 3600L}h" else if (ageS >= 60L) "${ageS / 60L}m" else "${ageS}s"
                NativeBridge.sendCallerUpdate(
                    "note",
                    "Approximate location (±${live.accuracy.toInt()} m, $ageLabel old) — GPS updating live…",
                )
            }
            return
        }
        val warmAt = BitaidState.lastFixAtSecs
        val warmLat = BitaidState.lastFixLat
        val warmLon = BitaidState.lastFixLon
        val warmAcc = BitaidState.lastFixAccuracyM
        if (warmAt > 0L && warmLat.isFinite() && warmLon.isFinite() && !(warmLat == 0.0 && warmLon == 0.0)) {
            val ageS = ((System.currentTimeMillis() / 1000L) - warmAt).coerceAtLeast(0L)
            val ageLabel = if (ageS >= 3600L) "${ageS / 3600L}h" else if (ageS >= 60L) "${ageS / 60L}m" else "${ageS}s"
            BitaidState.update {
                it.copy(logs = (it.logs + "[app] using warm fix ($ageLabel old, ±${warmAcc.toInt()} m) — GPS refining live").takeLast(200))
            }
            NativeBridge.sendRaiseAlert(true, warmLat, warmLon)
            if (ageS > 120L || warmAcc > 100f) {
                NativeBridge.sendCallerUpdate(
                    "note",
                    "Approximate location (±${warmAcc.toInt()} m, $ageLabel old) — GPS updating live…",
                )
            }
            return
        }
        val manual = manualCoords()
        if (manual != null) {
            NativeBridge.sendRaiseAlert(true, manual.first, manual.second)
            NativeBridge.sendCallerUpdate("note", "Manual location — GPS updating live…")
            return
        }
        // No fix at all yet: raise with cell only and stream live GPS as soon as it locks.
        NativeBridge.sendRaiseAlert(false, 0.0, 0.0)
        NativeBridge.sendCallerUpdate("note", "No GPS fix yet — updating live as soon as GPS locks…")
    }

    private fun pickEmergencyContact() {
        val intent = Intent(Intent.ACTION_PICK, ContactsContract.CommonDataKinds.Phone.CONTENT_URI)
        runCatching { contactPickerLauncher.launch(intent) }
            .onFailure { Toast.makeText(this, "No contacts app available — type the number below", Toast.LENGTH_SHORT).show() }
    }

    private fun dialStateEmergencyNumber() {
        val num = formState.stateEmergencyNumber.trim()
        if (num.isEmpty()) return
        val intent = Intent(Intent.ACTION_DIAL, Uri.parse("tel:${Uri.encode(num)}"))
        runCatching { startActivity(intent) }
            .onFailure { Toast.makeText(this, "Could not open phone dialer", Toast.LENGTH_SHORT).show() }
    }

    private fun completeOnboarding(goToTab: String) {
        activeTab = goToTab
        onboardingStep = STEP_MAIN
        getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putBoolean("onboarding_done", true)
            .putString("ui_mode", selectedRole)
            .apply()
        savePrefs()
    }

    private fun launchQrScanner() {
        val opts = ScanOptions().apply {
            setDesiredBarcodeFormats(ScanOptions.QR_CODE)
            setPrompt("Point at the QR code from your home node")
            setBeepEnabled(false)
            setOrientationLocked(false)
        }
        qrLauncher.launch(opts)
    }

    private fun pasteLightConfigFromClipboard() {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val raw = cm.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString()?.trim().orEmpty()
        if (raw.isEmpty()) {
            Toast.makeText(this, "Clipboard is empty", Toast.LENGTH_SHORT).show()
            return
        }
        applyLightConfigText(raw)
    }

    private fun applyLightConfigText(raw: String) {
        var coreKey = ""
        var tipSources = ""
        var anchor = ""
        var corePeer = ""
        var walletUrl = ""
        var pairToken = ""
        var bondColdKey = ""
        var bondColdOrigin = ""

        val lines = raw.lines().map { it.trim() }.filter { it.isNotEmpty() }
        if (lines.size == 1 && raw.contains('|')) {
            val parts = raw.split('|').map { it.trim() }
            if (parts.isNotEmpty()) coreKey = parts[0]
            if (parts.size > 1) tipSources = parts[1]
            if (parts.size > 2) anchor = parts[2]
            if (parts.size > 3) corePeer = parts[3]
            if (parts.size > 4) walletUrl = parts[4]
            if (parts.size > 5) pairToken = parts[5]
        } else {
            for (line in lines) {
                val lower = line.lowercase()
                when {
                    lower.startsWith("core pubkey:") -> coreKey = line.substringAfter(':').trim()
                    lower.startsWith("tip sources:") -> tipSources = line.substringAfter(':').trim()
                    lower.startsWith("anchor:") -> anchor = line.substringAfter(':').trim()
                    lower.startsWith("core peer:") -> corePeer = line.substringAfter(':').trim()
                    lower.startsWith("wallet:") -> walletUrl = line.substringAfter(':').trim()
                    lower.startsWith("pair:") -> pairToken = line.substringAfter(':').trim()
                    lower.startsWith("pair=") -> pairToken = line.substringAfter('=').trim()
                    lower.startsWith("bond cold key:") -> bondColdKey = line.substringAfter(':').trim()
                    lower.startsWith("bond cold origin:") -> bondColdOrigin = line.substringAfter(':').trim()
                }
            }
        }

        var filled = 0
        var next = formState
        if (corePeer.isNotEmpty()) {
            next = next.copy(peer = corePeer)
            filled++
        }
        if (coreKey.isNotEmpty()) {
            next = next.copy(coreKey = coreKey)
            filled++
        }
        if (tipSources.isNotEmpty()) {
            next = next.copy(tipSources = tipSources)
            filled++
        }
        if (anchor.isNotEmpty()) {
            next = next.copy(anchor = anchor)
            filled++
        }
        if (bondColdKey.isNotEmpty()) {
            next = next.copy(bondColdKey = bondColdKey)
            filled++
        }
        if (bondColdOrigin.isNotEmpty()) {
            next = next.copy(bondColdOrigin = bondColdOrigin)
            filled++
        }
        if (walletUrl.isNotEmpty()) {
            secretStore?.putRpcUrl(walletUrl)
            refreshRpcStatus()
            filled++
        }
        if (filled == 0) {
            Toast.makeText(
                this,
                "Text did not match app_light.txt (Core peer / Core pubkey / Tip sources / Anchor)",
                Toast.LENGTH_LONG,
            ).show()
            return
        }
        formState = next
        savePrefs()
        Toast.makeText(this, "Loaded $filled connection field(s)", Toast.LENGTH_SHORT).show()
        if (next.peer.isNotBlank() && next.coreKey.isNotBlank() && pairToken.isNotBlank()) {
            startAutoPairing(next.peer.trim(), next.coreKey.trim(), pairToken.trim())
        }
    }

    /**
     * Asks the home node whether this phone is already paired (e.g. by hand with PC_24). The Core
     * answers "paired" to a phone already in its own-keys list whatever token it sends, so a dummy
     * token is enough; an unpaired phone just gets a refusal and nothing changes. Runs only while
     * Tor is already up (never starts Tor for this) and at most once a minute.
     */
    private var lastPairCheckMs = 0L
    private fun checkPairingStatus() {
        if (phonePaired || pairingInProgress) return
        val peer = formState.peer.trim()
        val coreKey = formState.coreKey.trim()
        if (peer.isEmpty() || coreKey.isEmpty()) return
        val now = android.os.SystemClock.elapsedRealtime()
        if (now - lastPairCheckMs < 60_000L) return
        lastPairCheckMs = now
        val secretHex = runCatching {
            secretStore?.getOrCreateIdentityHex(formState.name.trim().ifEmpty { "phone1" })
        }.getOrNull() ?: return
        Thread {
            val err = NativeBridge.pairWithCore(peer, coreKey, secretHex, "0".repeat(32))
            if (err.isEmpty()) {
                runOnUiThread {
                    phonePaired = true
                    savePrefs()
                }
            }
        }.start()
    }

    private fun startAutoPairing(peer: String, coreKey: String, pairToken: String) {
        if (pairingInProgress) return
        val store = secretStore
        val secretHex = runCatching { store?.getOrCreateIdentityHex(formState.name.trim().ifEmpty { "phone1" }) }.getOrNull()
        if (secretHex.isNullOrBlank()) {
            pairingError = "Identity key unavailable"
            return
        }
        pairingInProgress = true
        pairingError = null
        val stateDir = java.io.File(noBackupFilesDir, "arti/state").absolutePath
        val cacheDirPath = java.io.File(cacheDir, "arti/cache").absolutePath
        Thread {
            var err = NativeBridge.pairWithCore(peer, coreKey, secretHex, pairToken)
            if (err == "tor_not_running") {
                val torErr = NativeBridge.startTor(stateDir, cacheDirPath)
                if (torErr.isEmpty()) {
                    NativeBridge.setTorDormant(false)
                    err = NativeBridge.pairWithCore(peer, coreKey, secretHex, pairToken)
                } else {
                    err = "Tor failed: $torErr"
                }
            }
            runOnUiThread {
                pairingInProgress = false
                if (err.isEmpty()) {
                    phonePaired = true
                    pairingError = null
                    savePrefs()
                    Toast.makeText(this, "Phone registered with your home node ✓", Toast.LENGTH_SHORT).show()
                } else {
                    pairingError = err
                }
            }
        }.start()
    }

    private fun copyLogsToClipboard() {
        val snap = BitaidState.snapshot
        val sb = StringBuilder()
        sb.append("Status: ").append(snap.status.name).append(" — ").append(snap.statusDetail).append('\n')
        sb.append("Summary: ").append(snap.passed).append(" passed, ").append(snap.failed).append(" failed\n\n")
        if (snap.m4Metrics.isNotEmpty()) {
            sb.append("=== M4 Measurements ===\n")
            for (m in snap.m4Metrics) {
                sb.append(m).append('\n')
            }
            sb.append('\n')
        }
        sb.append("=== Live Checks ===\n")
        for (c in snap.checks) {
            val tag = if (c.ok) "PASS" else "FAIL"
            val tail = if (c.detail.isNotBlank()) " (${c.detail})" else ""
            sb.append('[').append(tag).append("] ").append(c.what).append(tail).append('\n')
        }
        sb.append("\n=== Logs ===\n")
        for (line in snap.logs) {
            sb.append(line).append('\n')
        }
        BitaidState.readPreviousSessionLog(filesDir)?.let { (prevName, prevText) ->
            sb.append("\n=== Previous Session (").append(prevName).append(") ===\n")
            sb.append(prevText)
            if (!prevText.endsWith("\n")) sb.append('\n')
        }
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("Bitaid Report", sb.toString()))
        Toast.makeText(this, "Copied report to clipboard", Toast.LENGTH_SHORT).show()
    }

    private fun refreshRpcStatus() {
        rpcStoredState = try {
            secretStore?.getRpcUrl().orEmpty().isNotEmpty()
        } catch (_: Exception) {
            false
        }
    }

    private fun refreshPhonePubkey() {
        phonePubkeyHex = try {
            val sec = secretStore?.getOrCreateIdentityHex(formState.name.trim().ifEmpty { "phone1" }).orEmpty()
            if (sec.length == 64) NativeBridge.derivePubkeyHex(sec) else ""
        } catch (_: Exception) {
            ""
        }
    }

    private fun copyPhonePubkeyToClipboard() {
        if (phonePubkeyHex.isBlank()) return
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("Bitaid Phone Key", phonePubkeyHex))
        Toast.makeText(this, "Phone public key copied", Toast.LENGTH_SHORT).show()
    }

    private fun freeStorageMb(): Long = try {
        val stat = StatFs(filesDir.absolutePath)
        (stat.availableBlocksLong * stat.blockSizeLong) / (1024L * 1024L)
    } catch (_: Exception) {
        0L
    }

    private fun startRoleService(action: String) {
        refreshRpcStatus()
        if (!rpcStoredState) {
            BitaidState.update {
                it.copy(
                    status = ServiceStatus.OFF_DUTY,
                    statusDetail = "Wallet address not set: scan the code again or enter it in Settings",
                )
            }
            return
        }
        val manual = manualCoords()
        val recent = if (manual == null) recentLastKnownFix(maxAgeMs = 5 * 60 * 1000L) else null
        val pos = manual ?: recent?.let { Pair(it.lat, it.lon) }
        if (action == BitaidService.ACTION_START_RESPONDER && pos == null) {
            logLocationDiagnostics()
            val hasFine = ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
            val hasCoarse = ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED
            val lm = getSystemService(Context.LOCATION_SERVICE) as LocationManager
            val locEnabled = LocationManagerCompat.isLocationEnabled(lm)
            if ((hasFine || hasCoarse) && locEnabled) {
                BitaidState.update {
                    it.copy(status = ServiceStatus.CONNECTING, statusDetail = "Getting your location...")
                }
                requestFreshFix(timeoutMs = 5_000L) { fix ->
                    if (fix != null) {
                        val fresh = recentLastKnownFix(maxAgeMs = 5 * 60 * 1000L)
                        launchRoleServiceIntent(action, manual = false, pos = fix, recent = fresh)
                    } else {
                        logLocationDiagnostics()
                        val msg = if (!hasFine && hasCoarse) {
                            "Precise location is off — tap the banner above to allow it, or enter coordinates"
                        } else {
                            "No location fix yet — step near a window or enter coordinates in Settings"
                        }
                        BitaidState.update { it.copy(status = ServiceStatus.OFF_DUTY, statusDetail = msg) }
                    }
                }
                return
            }
            val msg = when {
                !hasFine && !hasCoarse -> "Location permission needed — tap to allow location in Settings"
                !locEnabled -> "Location is turned off in Android settings"
                else -> "Precise location is off — tap to allow it"
            }
            BitaidState.update {
                it.copy(status = ServiceStatus.OFF_DUTY, statusDetail = msg)
            }
            return
        }
        if (action != BitaidService.ACTION_START_RESPONDER && pos == null) {
            // a call for help never goes out without a position: the role would otherwise fall back to
            // its built-in test coordinates and send responders to the wrong place. Ask the GPS for a
            // fix (15 s), then take the newest fix the phone has of any age, and only then give up.
            BitaidState.update {
                it.copy(status = ServiceStatus.CONNECTING, statusDetail = "Getting your location...")
            }
            requestFreshFix(timeoutMs = 15_000L) { fix ->
                if (fix != null) {
                    launchRoleServiceIntent(action, manual = false, pos = fix, recent = recentLastKnownFix(maxAgeMs = 5 * 60 * 1000L))
                } else {
                    val stale = recentLastKnownFix(maxAgeMs = Long.MAX_VALUE)
                    if (stale != null) {
                        BitaidState.update {
                            it.copy(logs = (it.logs + "[app] No fresh fix; calling with the last known position (${stale.ageMs / 60_000} min old, ±${stale.accuracyM.toInt()} m)").takeLast(200))
                        }
                        launchRoleServiceIntent(action, manual = false, pos = Pair(stale.lat, stale.lon), recent = stale)
                    } else {
                        BitaidState.update {
                            it.copy(
                                status = ServiceStatus.OFF_DUTY,
                                statusDetail = "No location yet: step outside or near a window and try again, or enter coordinates in Settings",
                            )
                        }
                    }
                }
            }
            return
        }
        launchRoleServiceIntent(action, manual = manual != null, pos = pos, recent = recent)
    }

    private fun launchRoleServiceIntent(
        action: String,
        manual: Boolean,
        pos: Pair<Double, Double>?,
        recent: CachedFix?,
    ) {
        val f = formState
        val intent = Intent(this, BitaidService::class.java).apply {
            this.action = action
            putExtra(BitaidService.EXTRA_MANUAL_LOC, manual)
            putExtra(BitaidService.EXTRA_NAME, f.name.trim().ifEmpty { "phone1" })
            putExtra(BitaidService.EXTRA_PEER, f.peer.trim())
            putExtra(BitaidService.EXTRA_CORE_KEY, f.coreKey.trim())
            putExtra(BitaidService.EXTRA_TIP_SOURCES, f.tipSources.trim())
            putExtra(BitaidService.EXTRA_ANCHOR, f.anchor.trim())
            putExtra(BitaidService.EXTRA_BOND_COLD_KEY, f.bondColdKey.trim())
            putExtra(BitaidService.EXTRA_BOND_COLD_ORIGIN, f.bondColdOrigin.trim())
            putExtra(BitaidService.EXTRA_WALLET, f.wallet.trim().ifEmpty { "w" })
            putExtra(BitaidService.EXTRA_POOL, f.pool.trim().ifEmpty { "bitaid" })
            putExtra(BitaidService.EXTRA_SAT_SCALE, f.satScale.trim().ifEmpty { "1" })
            putExtra(BitaidService.EXTRA_TIME_SCALE, f.timeScale.trim().ifEmpty { "1" })
            putExtra(BitaidService.EXTRA_AUTO_ACCEPT, f.autoAccept)
            putExtra(BitaidService.EXTRA_REACH_M, f.reachM.trim().toLongOrNull() ?: 1500L)
            putExtra(BitaidService.EXTRA_TRAVEL_MODE, f.travelMode.trim().ifEmpty { "walk" })
            putExtra(BitaidService.EXTRA_MAX_DISTANCE_M, f.maxDistanceM.trim().toLongOrNull() ?: 0L)
            putExtra(BitaidService.EXTRA_MIN_DEPOSIT, f.minDeposit.trim().toLongOrNull() ?: 0L)
            putExtra(BitaidService.EXTRA_MIN_REWARD, f.minReward.trim().toLongOrNull() ?: 0L)
            putExtra(BitaidService.EXTRA_MIN_BOUNTY, f.minBounty.trim().toLongOrNull() ?: 1L)
            putExtra(BitaidService.EXTRA_TWOFA_SCHEME, f.twofaScheme.trim().lowercase().ifBlank { "bip340" })
            putExtra(BitaidService.EXTRA_TWOFA_PUBKEY, f.twofaPubkeyHex.trim())
            putExtra(BitaidService.EXTRA_TWOFA_CREDENTIAL_ID, f.twofaCredentialId.trim())
            putExtra(BitaidService.EXTRA_TWOFA_RP_ID, f.twofaRpId.trim().ifBlank { "bitaid" })
            putExtra(BitaidService.EXTRA_TWOFA_DERIVATION_PATH, f.twofaDerivationPath.trim())
            putExtra(BitaidService.EXTRA_CALLER_DEPOSIT, f.callerDeposit)
            putExtra(BitaidService.EXTRA_CALLER_BOUNTY, f.callerBounty)
            putExtra(BitaidService.EXTRA_CALLER_INTERVENER_PCT, f.callerIntervenerPct)
            putExtra(BitaidService.EXTRA_CALLER_CAPTURE_PCT, f.callerCapturePct.coerceIn(0, 50))
            putExtra(BitaidService.EXTRA_CALLER_REWARD, f.callerReward)
            putExtra(BitaidService.EXTRA_CALLER_SEAT_CLASS, f.callerSeatClass)
            if (pos != null) {
                putExtra(BitaidService.EXTRA_HAS_LOC, true)
                putExtra(BitaidService.EXTRA_LAT, pos.first)
                putExtra(BitaidService.EXTRA_LON, pos.second)
                if (recent != null) {
                    putExtra(BitaidService.EXTRA_POS_AT, recent.epochSecs)
                    putExtra(BitaidService.EXTRA_POS_ACCURACY_M, recent.accuracyM)
                }
            } else {
                putExtra(BitaidService.EXTRA_HAS_LOC, false)
            }
        }
        ContextCompat.startForegroundService(this, intent)
    }

    private fun sendServiceAction(action: String) {
        startService(Intent(this, BitaidService::class.java).apply { this.action = action })
    }

    private fun manualCoords(): Pair<Double, Double>? {
        val la = formState.lat.trim().toDoubleOrNull() ?: return null
        val lo = formState.lon.trim().toDoubleOrNull() ?: return null
        if (!la.isFinite() || !lo.isFinite() || la !in -90.0..90.0 || lo !in -180.0..180.0) return null
        return Pair(la, lo)
    }

    /** Single-shot position for the ResponderHome street map (never continuous tracking). */
    private fun locateMapOnce(forceFresh: Boolean = false) {
        val manual = manualCoords()
        if (manual != null) {
            mapCenter = manual
            return
        }
        if (!forceFresh) {
            val cached = recentLastKnownFix(maxAgeMs = 30 * 60 * 1000L)
            if (cached != null) {
                mapCenter = cached.lat to cached.lon
                return
            }
        }
        requestFreshFix(timeoutMs = 5_000L) { fix ->
            if (fix != null) {
                mapCenter = fix
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun requestFreshFix(timeoutMs: Long = 10_000L, onDone: (Pair<Double, Double>?) -> Unit) {
        val hasFine = ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
        val hasCoarse = ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED
        if (!hasFine && !hasCoarse) {
            logLocationDiagnostics()
            onDone(null)
            return
        }
        val lm = getSystemService(Context.LOCATION_SERVICE) as LocationManager
        if (!LocationManagerCompat.isLocationEnabled(lm)) {
            logLocationDiagnostics()
            onDone(fallbackRecentFix())
            return
        }
        val provider = when {
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
                lm.isProviderEnabled(LocationManager.FUSED_PROVIDER) -> LocationManager.FUSED_PROVIDER
            hasFine && lm.isProviderEnabled(LocationManager.GPS_PROVIDER) -> LocationManager.GPS_PROVIDER
            lm.isProviderEnabled(LocationManager.NETWORK_PROVIDER) -> LocationManager.NETWORK_PROVIDER
            else -> null
        }
        if (provider == null) {
            logLocationDiagnostics()
            onDone(fallbackRecentFix())
            return
        }
        val finished = AtomicBoolean(false)
        val finish: (Location?) -> Unit = { loc ->
            if (finished.compareAndSet(false, true)) {
                if (loc != null) {
                    onDone(Pair(loc.latitude, loc.longitude))
                } else {
                    logLocationDiagnostics()
                    onDone(fallbackRecentFix())
                }
            }
        }

        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val cs = CancellationSignal()
                mainHandler.postDelayed({
                    cs.cancel()
                    finish(null)
                }, timeoutMs)
                lm.getCurrentLocation(provider, cs, mainExecutor) { loc -> finish(loc) }
            } else {
                val listener = object : LocationListener {
                    override fun onLocationChanged(loc: Location) {
                        lm.removeUpdates(this)
                        finish(loc)
                    }
                }
                mainHandler.postDelayed({
                    lm.removeUpdates(listener)
                    finish(null)
                }, timeoutMs)
                lm.requestSingleUpdate(provider, listener, Looper.getMainLooper())
            }
        } catch (_: SecurityException) {
            logLocationDiagnostics()
            finish(null)
        }
    }

    private var warmListener: LocationListener? = null
    private var warmFix: Location? = null

    /** Watches GPS (and the network provider for a quick first fix) while the caller is ready. */
    private fun startCallerGpsWarm() {
        if (warmListener != null) return
        val hasFine = ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
        val hasCoarse = ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED
        if (!hasFine && !hasCoarse) return
        val lm = getSystemService(Context.LOCATION_SERVICE) as LocationManager
        if (!LocationManagerCompat.isLocationEnabled(lm)) return
        warmFix = bestLastKnownLocation(lm, hasFine, hasCoarse)
        val listener = object : LocationListener {
            override fun onLocationChanged(loc: Location) {
                val cur = warmFix
                // a newer fix wins unless it is much less accurate than one under 15 s old
                val curAge = cur?.let { (loc.elapsedRealtimeNanos - it.elapsedRealtimeNanos) / 1_000_000_000L } ?: Long.MAX_VALUE
                if (cur == null || curAge > 15 || loc.accuracy <= cur.accuracy * 2f) warmFix = loc
            }
        }
        val providers = buildList {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && runCatching { lm.isProviderEnabled(LocationManager.FUSED_PROVIDER) }.getOrDefault(false)) {
                add(LocationManager.FUSED_PROVIDER)
            } else if (hasFine && runCatching { lm.isProviderEnabled(LocationManager.GPS_PROVIDER) }.getOrDefault(false)) {
                add(LocationManager.GPS_PROVIDER)
            }
            if (runCatching { lm.isProviderEnabled(LocationManager.NETWORK_PROVIDER) }.getOrDefault(false)) {
                add(LocationManager.NETWORK_PROVIDER)
            }
        }
        if (providers.isEmpty()) return
        try {
            providers.forEach { lm.requestLocationUpdates(it, 5_000L, 0f, listener, Looper.getMainLooper()) }
            warmListener = listener
        } catch (_: SecurityException) {
        }
    }

    private fun stopCallerGpsWarm() {
        val l = warmListener ?: return
        val lm = getSystemService(Context.LOCATION_SERVICE) as LocationManager
        runCatching { lm.removeUpdates(l) }
        warmListener = null
    }

    /** The watched fix, if it is recent and accurate enough to send without waiting. */
    private fun liveCallerFix(): Location? {
        val f = warmFix ?: return null
        val ageS = (SystemClock.elapsedRealtimeNanos() - f.elapsedRealtimeNanos) / 1_000_000_000L
        return f.takeIf { ageS in 0..30 && f.accuracy <= 100f }
    }

    private fun logLocationDiagnostics() {
        val hasFine = ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
        val hasCoarse = ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED
        val lm = getSystemService(Context.LOCATION_SERVICE) as LocationManager
        val enabled = LocationManagerCompat.isLocationEnabled(lm)
        val gps = runCatching { lm.isProviderEnabled(LocationManager.GPS_PROVIDER) }.getOrDefault(false)
        val network = runCatching { lm.isProviderEnabled(LocationManager.NETWORK_PROVIDER) }.getOrDefault(false)
        val fused = Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
            runCatching { lm.isProviderEnabled(LocationManager.FUSED_PROVIDER) }.getOrDefault(false)
        val latest = bestLastKnownLocation(lm, hasFine, hasCoarse)
        val ageStr = if (latest != null) {
            val ageSec = ((SystemClock.elapsedRealtimeNanos() - latest.elapsedRealtimeNanos).coerceAtLeast(0L)) / 1_000_000_000L
            "${ageSec}s(${latest.provider},acc=${latest.accuracy.toInt()}m)"
        } else {
            "none"
        }
        val line = "[app] location: fine=$hasFine coarse=$hasCoarse enabled=$enabled gps=$gps network=$network fused=$fused lastFixAge=$ageStr"
        BitaidState.update { it.copy(logs = (it.logs + line).takeLast(200)) }
    }

    private fun bestLastKnownLocation(lm: LocationManager, hasFine: Boolean, hasCoarse: Boolean): Location? {
        if (!hasFine && !hasCoarse) return null
        val candidates = mutableListOf<Location>()
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                lm.getLastKnownLocation(LocationManager.FUSED_PROVIDER)?.let { candidates.add(it) }
            }
            if (hasFine) {
                lm.getLastKnownLocation(LocationManager.GPS_PROVIDER)?.let { candidates.add(it) }
            }
            lm.getLastKnownLocation(LocationManager.NETWORK_PROVIDER)?.let { candidates.add(it) }
        } catch (_: SecurityException) {
        }
        return candidates.maxByOrNull { it.elapsedRealtimeNanos }
    }

    private data class CachedFix(
        val lat: Double,
        val lon: Double,
        val accuracyM: Float,
        val ageMs: Long,
        val epochSecs: Long,
    )

    private fun fallbackRecentFix(): Pair<Double, Double>? {
        val recent = recentLastKnownFix(maxAgeMs = 5 * 60 * 1000L)
        if (recent != null) {
            val ageSec = recent.ageMs / 1000L
            BitaidState.update {
                it.copy(logs = (it.logs + "[app] No fresh GPS fix; using cached fix (${ageSec}s old)").takeLast(200))
            }
            return Pair(recent.lat, recent.lon)
        }
        BitaidState.update {
            it.copy(logs = (it.logs + "[app] No recent GPS fix (<5 min); raising alert without position").takeLast(200))
        }
        return null
    }

    private fun recentLastKnownFix(maxAgeMs: Long): CachedFix? {
        val hasFine = ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
        val hasCoarse = ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED
        if (!hasFine && !hasCoarse) return null
        val lm = getSystemService(Context.LOCATION_SERVICE) as LocationManager
        val best = bestLastKnownLocation(lm, hasFine, hasCoarse) ?: return null
        val ageMs = ((SystemClock.elapsedRealtimeNanos() - best.elapsedRealtimeNanos).coerceAtLeast(0L)) / 1_000_000L
        if (ageMs > maxAgeMs) return null
        val epochSecs = ((System.currentTimeMillis() - ageMs).coerceAtLeast(0L)) / 1000L
        return CachedFix(
            lat = best.latitude,
            lon = best.longitude,
            accuracyM = best.accuracy,
            ageMs = ageMs,
            epochSecs = epochSecs,
        )
    }

    private fun requestRuntimePermissions() {
        val need = mutableListOf<String>()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
        ) {
            need.add(Manifest.permission.POST_NOTIFICATIONS)
        }
        val hasFine = ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
        val hasCoarse = ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED
        if (!hasFine || !hasCoarse) {
            need.add(Manifest.permission.ACCESS_FINE_LOCATION)
            need.add(Manifest.permission.ACCESS_COARSE_LOCATION)
        }
        if (need.isNotEmpty()) {
            ActivityCompat.requestPermissions(this, need.toTypedArray(), 100)
        }
    }

    private fun requestCameraPermission() {
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            ActivityCompat.requestPermissions(this, arrayOf(Manifest.permission.CAMERA), 102)
        }
    }

    private fun openAppSettings() {
        val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS).apply {
            data = Uri.parse("package:$packageName")
        }
        startActivity(intent)
    }

    private fun requestEquipmentPermissions() {
        val need = mutableListOf<String>()
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            need.add(Manifest.permission.CAMERA)
        }
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) != PackageManager.PERMISSION_GRANTED) {
            need.add(Manifest.permission.RECORD_AUDIO)
        }
        if (need.isNotEmpty()) {
            ActivityCompat.requestPermissions(this, need.toTypedArray(), 101)
        }
    }

    private fun requestBatteryExemption() {
        val intent = Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
            data = Uri.parse("package:$packageName")
        }
        startActivity(intent)
    }

    private fun loadPrefs() {
        val p = getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        phonePaired = p.getBoolean("phone_paired", false)
        val ack = p.getBoolean("auto_accept_ack", false)
        formState = AppFormState(
            name = p.getString("name", "phone1").orEmpty(),
            peer = p.getString("peer", "").orEmpty(),
            coreKey = p.getString("core_key", "").orEmpty(),
            tipSources = p.getString("tip_sources", "").orEmpty(),
            anchor = p.getString("anchor", "").orEmpty(),
            bondColdKey = p.getString("bond_cold_key", "").orEmpty(),
            bondColdOrigin = p.getString("bond_cold_origin", "").orEmpty(),
            wallet = p.getString("wallet", "w").orEmpty(),
            pool = p.getString("pool", "bitaid").orEmpty(),
            satScale = p.getString("sat_scale", "1").orEmpty(),
            timeScale = p.getString("time_scale", "1").orEmpty(),
            lat = p.getString("lat", "").orEmpty(),
            lon = p.getString("lon", "").orEmpty(),
            autoAcceptAck = ack,
            autoAccept = ack && p.getBoolean("auto_accept", false) && p.getString("twofa_pubkey_hex", "").isNullOrBlank(),
            twofaScheme = p.getString("twofa_scheme", "fido2-es256").orEmpty().ifBlank { "fido2-es256" },
            twofaPubkeyHex = p.getString("twofa_pubkey_hex", "").orEmpty(),
            twofaCredentialId = p.getString("twofa_credential_id", "").orEmpty(),
            twofaRpId = p.getString("twofa_rp_id", "bitaid").orEmpty().ifBlank { "bitaid" },
            twofaDerivationPath = p.getString("twofa_derivation_path", "").orEmpty(),
            reachM = p.getString("reach_m", "1500").orEmpty(),
            travelMode = p.getString("travel_mode", "walk").orEmpty().ifBlank { "walk" },
            maxDistanceM = p.getString("max_distance_m", "1000").orEmpty(),
            minDeposit = p.getString("min_deposit", "0").orEmpty(),
            minReward = p.getString("min_reward", "0").orEmpty(),
            minBounty = p.getString("min_bounty", "1").orEmpty(),
            callerDeposit = p.getLong("caller_deposit", 100_000L),
            callerBounty = p.getLong("caller_bounty", 300_000L),
            callerReward = p.getLong("caller_reward", 600_000L),
            callerSeatClass = p.getString("caller_seat_class", "") ?: "",
            callerIntervenerPct = p.getInt("caller_intervener_pct", 70).coerceIn(50, 90),
            callerCapturePct = p.getInt("caller_capture_pct", 50).coerceIn(0, 50),
            sosFallback = p.getString("sos_fallback", "hold").orEmpty(),
            normalPin = p.getString("normal_pin", "").orEmpty(),
            duressPin = p.getString("duress_pin", "").orEmpty(),
            stateEmergencyEnabled = p.getBoolean("state_emergency_enabled", false),
            stateEmergencyNumber = p.getString("state_emergency_number", "").orEmpty(),
            stateEmergencyLabel = p.getString("state_emergency_label", "").orEmpty(),
            callerCallbackNumber = p.getString("caller_callback_number", "").orEmpty(),
            fiatCurrency = p.getString("fiat_currency", "USD").orEmpty().ifBlank { "USD" },
            appearance = p.getString("appearance", "system").orEmpty().ifBlank { "system" },
        )
        navPrivacyAck = p.getBoolean("nav_privacy_ack", false)
        val savedMode = p.getString("ui_mode", "").orEmpty()
        selectedRole = if (savedMode == MODE_CALLER) MODE_CALLER else MODE_RESPONDER
        activeTab = selectedRole
        val done = p.getBoolean("onboarding_done", false) || formState.peer.isNotBlank()
        onboardingStep = if (done) STEP_MAIN else STEP_ROLE
        refreshRpcStatus()
    }

    private fun resolveNavAppLabel(): String {
        val gmaps = Intent(Intent.ACTION_VIEW, Uri.parse("google.navigation:q=0,0"))
            .setPackage("com.google.android.apps.maps")
        if (gmaps.resolveActivity(packageManager) != null) {
            return "Google Maps"
        }
        val geo = Intent(Intent.ACTION_VIEW, Uri.parse("geo:0,0?q=0,0(Bitaid)"))
        val ri = geo.resolveActivityInfo(packageManager, 0)
        return ri?.loadLabel(packageManager)?.toString()?.takeIf { it.isNotBlank() } ?: "Maps app"
    }

    private fun launchTurnByTurnNavigation(lat: Double, lon: Double) {
        val gmaps = Intent(Intent.ACTION_VIEW, Uri.parse("google.navigation:q=$lat,$lon"))
            .setPackage("com.google.android.apps.maps")
        if (gmaps.resolveActivity(packageManager) != null) {
            startActivity(gmaps)
            return
        }
        val geo = Intent(Intent.ACTION_VIEW, Uri.parse("geo:$lat,$lon?q=$lat,$lon(Bitaid+Alert)"))
        if (geo.resolveActivity(packageManager) != null) {
            startActivity(geo)
        } else {
            Toast.makeText(this, "No navigation app installed (try OsmAnd or Organic Maps)", Toast.LENGTH_LONG).show()
        }
    }

    private fun savePrefs() {
        val f = formState
        getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putBoolean("phone_paired", phonePaired)
            .putString("ui_mode", selectedRole)
            .putString("name", f.name.trim())
            .putString("peer", f.peer.trim())
            .putString("core_key", f.coreKey.trim())
            .putString("tip_sources", f.tipSources.trim())
            .putString("anchor", f.anchor.trim())
            .putString("bond_cold_key", f.bondColdKey.trim())
            .putString("bond_cold_origin", f.bondColdOrigin.trim())
            .putString("wallet", f.wallet.trim())
            .putString("pool", f.pool.trim())
            .putString("sat_scale", f.satScale.trim())
            .putString("time_scale", f.timeScale.trim())
            .putString("lat", f.lat.trim())
            .putString("lon", f.lon.trim())
            .putBoolean("auto_accept_ack", f.autoAcceptAck)
            .putBoolean("auto_accept", f.autoAccept && f.twofaPubkeyHex.trim().isBlank())
            .putString("twofa_scheme", f.twofaScheme.trim().lowercase().ifBlank { "fido2-es256" })
            .putString("twofa_pubkey_hex", f.twofaPubkeyHex.trim())
            .putString("twofa_credential_id", f.twofaCredentialId.trim())
            .putString("twofa_rp_id", f.twofaRpId.trim().ifBlank { "bitaid" })
            .putString("twofa_derivation_path", f.twofaDerivationPath.trim())
            .putString("reach_m", f.reachM.trim())
            .putString("travel_mode", f.travelMode.trim().ifEmpty { "walk" })
            .putString("max_distance_m", f.maxDistanceM.trim())
            .putString("min_deposit", f.minDeposit.trim())
            .putString("min_reward", f.minReward.trim())
            .putString("min_bounty", f.minBounty.trim())
            .putLong("caller_deposit", f.callerDeposit)
            .putLong("caller_bounty", f.callerBounty)
            .putLong("caller_reward", f.callerReward)
            .putString("caller_seat_class", f.callerSeatClass)
            .putInt("caller_intervener_pct", f.callerIntervenerPct)
            .putInt("caller_capture_pct", f.callerCapturePct.coerceIn(0, 50))
            .putString("sos_fallback", f.sosFallback)
            .putString("normal_pin", f.normalPin)
            .putString("duress_pin", f.duressPin)
            .putBoolean("state_emergency_enabled", f.stateEmergencyEnabled)
            .putString("state_emergency_number", f.stateEmergencyNumber.trim())
            .putString("state_emergency_label", f.stateEmergencyLabel.trim())
            .putString("caller_callback_number", f.callerCallbackNumber.trim())
            .putString("fiat_currency", f.fiatCurrency)
            .putString("appearance", f.appearance)
            .remove("rpc")
            .apply()
    }

    private fun buildPermissionChecklistState(
        hasFineLoc: Boolean,
        hasCamPerm: Boolean,
        hasMicPerm: Boolean,
        hasBattery: Boolean,
    ): PermissionChecklistState {
        val hasBgLoc = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_BACKGROUND_LOCATION) == PackageManager.PERMISSION_GRANTED
        } else {
            hasFineLoc
        }
        val hasNotif = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
        val hasFsi = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            nm.canUseFullScreenIntent()
        } else {
            true
        }
        val mfg = Build.MANUFACTURER.lowercase()
        val isXiaomi = mfg.contains("xiaomi") || mfg.contains("redmi") || mfg.contains("poco")
        return PermissionChecklistState(
            hasFineLocation = hasFineLoc,
            hasBackgroundLocation = hasBgLoc,
            hasNotifications = hasNotif,
            hasMicrophone = hasMicPerm,
            hasCamera = hasCamPerm,
            hasBatteryExemption = hasBattery,
            hasFullScreenIntent = hasFsi,
            alarmVolumeZero = EmergencyAlarm.isAlarmVolumeZero(this),
            isXiaomiDevice = isXiaomi,
        )
    }

    private fun requestFineLocationPermission() {
        ActivityCompat.requestPermissions(
            this,
            arrayOf(Manifest.permission.ACCESS_FINE_LOCATION, Manifest.permission.ACCESS_COARSE_LOCATION),
            201,
        )
    }

    private fun requestBackgroundLocationPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ActivityCompat.requestPermissions(
                this,
                arrayOf(Manifest.permission.ACCESS_BACKGROUND_LOCATION),
                202,
            )
        }
    }

    private fun requestNotificationsPermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ActivityCompat.requestPermissions(
                this,
                arrayOf(Manifest.permission.POST_NOTIFICATIONS),
                203,
            )
        }
    }

    private fun requestSinglePermission(perm: String, reqCode: Int) {
        ActivityCompat.requestPermissions(this, arrayOf(perm), reqCode)
    }

    private fun openFullScreenIntentSettings() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val intent = Intent(Settings.ACTION_MANAGE_APP_USE_FULL_SCREEN_INTENT).apply {
                data = Uri.parse("package:$packageName")
            }
            runCatching { startActivity(intent) }.onFailure { openAppSettings() }
        } else {
            openAppSettings()
        }
    }

    private fun openAlertChannelSettings() {
        val intent = Intent(Settings.ACTION_CHANNEL_NOTIFICATION_SETTINGS).apply {
            putExtra(Settings.EXTRA_APP_PACKAGE, packageName)
            putExtra(Settings.EXTRA_CHANNEL_ID, BitaidService.CHANNEL_ALERT)
        }
        runCatching { startActivity(intent) }.onFailure { openAppSettings() }
    }

    companion object {
        const val EXTRA_LOCKSCREEN_SOS = "lockscreen_sos"
        const val EXTRA_SOS_TRIGGER_KIND = "sos_trigger_kind"
        const val EXTRA_SOS_TOKEN = "sos_token"
        const val EXTRA_OPEN_EMERGENCY = "open_emergency"
        /** Random per process; never leaves it. Proves an SOS intent came from BitaidService. */
        internal val SOS_TOKEN: String = java.util.UUID.randomUUID().toString()

        private const val PREFS = "bitaid_ui_prefs"
        private const val MODE_CALLER = "caller"
        private const val MODE_RESPONDER = "responder"
        private const val STEP_ROLE = "role"
        private const val STEP_PAIR = "pair"
        private const val STEP_PERMS = "perms"
        private const val STEP_EQUIP = "equip"
        private const val STEP_MAIN = "main"
    }
}
