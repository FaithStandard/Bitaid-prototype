package com.bitaid.app

import android.Manifest
import android.app.AlarmManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.hardware.Sensor
import android.hardware.SensorManager
import android.hardware.TriggerEvent
import android.hardware.TriggerEventListener
import android.location.Location
import android.location.LocationListener
import android.location.LocationManager
import android.net.ConnectivityManager
import android.net.Network
import android.os.BatteryManager
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * M4 step 4: Foreground service keeping Arti Tor and the active role alive with screen off.
 *
 * - Flips to `ON_DUTY` only on `Event::Listening` (shows `CONNECTING` until then).
 * - Passes `--exit-after 86400`, `--settle-wait 1800`, `--pool`, `BITAID_SAT_SCALE`, `BITAID_TIME_SCALE`.
 * - If `startRole` reports `"role still running"`, queues the config and relaunches on `RoleExited`
 *   instead of reporting a fault.
 */
class BitaidService : Service() {

    private val worker = Executors.newSingleThreadScheduledExecutor()
    private val wantOnDuty = AtomicBoolean(false)

    private var secretStore: KeystoreSecretStore? = null
    private var payoutQueue: PayoutAddressQueue? = null
    private var storeInitError: String? = null
    private var connectivityManager: ConnectivityManager? = null
    private var networkCallback: ConnectivityManager.NetworkCallback? = null

    @Volatile
    private var lastNetworkHandle: Long? = null

    @Volatile
    private var pendingRelaunch: RoleLaunchConfig? = null

    private var wakeLock: PowerManager.WakeLock? = null
    private var locationManager: LocationManager? = null
    private var dutyLocationListener: LocationListener? = null
    private var motionSensorManager: SensorManager? = null
    private var motionTriggerListener: TriggerEventListener? = null
    private var motionBurstStopTask: ScheduledFuture<*>? = null
    private var roleStartedAtMs: Long = 0L
    private var consecutiveQuickFails: Int = 0

    // M4 measurement state: screen-off alert delivery & duty battery drain
    @Volatile
    private var screenOffSinceMs: Long? = null
    private var screenReceiver: BroadcastReceiver? = null
    @Volatile
    private var dutyBatteryStartMs: Long = 0L
    @Volatile
    private var dutyBatteryStartPct: Int = -1
    @Volatile
    private var dutyBatteryStartUah: Int = Int.MIN_VALUE
    private var batteryCheckpointTask: ScheduledFuture<*>? = null
    private var livenessTask: ScheduledFuture<*>? = null
    @Volatile
    private var ballotReminderSentForCase: String? = null
    @Volatile
    private var ringingCaseId: String? = null
    @Volatile
    private var lastGpsFixMs: Long = 0L
    @Volatile
    private var lastGpsAccuracyM: Float = Float.MAX_VALUE
    @Volatile
    private var stationarySinceFix: Boolean = false
    // Whether the latest fix showed the phone moving (speed, or displacement beyond its accuracy).
    private var lastFixMoving: Boolean = true
    @Volatile
    private var lastFixLat: Double = Double.NaN
    @Volatile
    private var lastFixLon: Double = Double.NaN
    @Volatile
    private var lastFixAccM: Float = Float.MAX_VALUE
    @Volatile
    private var lastFixAtSecs: Long = 0L
    @Volatile
    private var restoredAfterBoot: Boolean = false
    private var volumeFlipDetector: VolumeFlipSosDetector? = null

    data class RoleLaunchConfig(
        val role: String,
        val nodeName: String,
        val peerOnion: String,
        val coreKey: String,
        val tipSources: String,
        val anchor: String,
        val bondColdKey: String = "",
        val bondColdOrigin: String = "",
        val wallet: String,
        val pool: String,
        val satScale: String,
        val timeScale: String,
        val lat: Double?,
        val lon: Double?,
        val posAtSecs: Long = 0L,
        val posAccuracyM: Float = -1f,
        val autoAccept: Boolean = false,
        val reachM: Long = 1500L,
        val travelMode: String = "walk",
        val maxDistanceM: Long = 0L,
        val minDeposit: Long = 0L,
        val minReward: Long = 0L,
        val minBounty: Long = 1L,
        val twofaScheme: String = "bip340",
        val twofaPubkey: String = "",
        val twofaCredentialId: String = "",
        val twofaRpId: String = "bitaid",
        val twofaDerivationPath: String = "",
        val callerDeposit: Long = 100_000L,
        val callerBounty: Long = 300_000L,
        val callerIntervenerPct: Int = 70,
        val callerCapturePct: Int = 50,
        val callerReward: Long = 600_000L,
        val callerSeatClass: String = "",
    )

    override fun onCreate() {
        super.onCreate()
        BitaidState.initDiagLog(filesDir)
        createChannels()
        try {
            val store = KeystoreSecretStore(applicationContext)
            secretStore = store
            payoutQueue = PayoutAddressQueue(store)
            if (!NativeBridge.installSecretStore(store)) {
                storeInitError = "Failed to install SecretStore in native layer"
            }
        } catch (e: Exception) {
            storeInitError = "The secure store cannot be opened: ${e.message}"
        }
        registerFilteredNetworkCallback()
        registerScreenReceiver()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START_RESPONDER, ACTION_START_CALLER -> {
                val initErr = storeInitError
                if (initErr != null || secretStore == null) {
                    faultAndStop(initErr ?: "The secure store cannot be opened")
                    return START_NOT_STICKY
                }
                val role = if (intent.action == ACTION_START_CALLER) "caller" else "responder"
                val hasLoc = intent.getBooleanExtra(EXTRA_HAS_LOC, false)
                val lat = if (hasLoc) intent.getDoubleExtra(EXTRA_LAT, Double.NaN) else null
                val lon = if (hasLoc) intent.getDoubleExtra(EXTRA_LON, Double.NaN) else null
                val validLoc = lat != null && lon != null && lat.isFinite() && lon.isFinite() &&
                    lat in -90.0..90.0 && lon in -180.0..180.0

                if (role == "responder" && !validLoc) {
                    faultAndStop("No position — cannot go on duty")
                    return START_NOT_STICKY
                }

                val cfg = RoleLaunchConfig(
                    role = role,
                    nodeName = intent.getStringExtra(EXTRA_NAME) ?: role,
                    peerOnion = intent.getStringExtra(EXTRA_PEER) ?: "",
                    coreKey = intent.getStringExtra(EXTRA_CORE_KEY) ?: "",
                    tipSources = intent.getStringExtra(EXTRA_TIP_SOURCES) ?: "",
                    anchor = intent.getStringExtra(EXTRA_ANCHOR) ?: "",
                    bondColdKey = intent.getStringExtra(EXTRA_BOND_COLD_KEY) ?: "",
                    bondColdOrigin = intent.getStringExtra(EXTRA_BOND_COLD_ORIGIN) ?: "",
                    wallet = intent.getStringExtra(EXTRA_WALLET) ?: "w",
                    pool = intent.getStringExtra(EXTRA_POOL) ?: "bitaid",
                    satScale = intent.getStringExtra(EXTRA_SAT_SCALE) ?: "1",
                    timeScale = intent.getStringExtra(EXTRA_TIME_SCALE) ?: "1",
                    lat = if (validLoc) lat else null,
                    lon = if (validLoc) lon else null,
                    posAtSecs = intent.getLongExtra(EXTRA_POS_AT, 0L),
                    posAccuracyM = intent.getFloatExtra(EXTRA_POS_ACCURACY_M, -1f),
                    autoAccept = intent.getBooleanExtra(EXTRA_AUTO_ACCEPT, false),
                    reachM = intent.getLongExtra(EXTRA_REACH_M, 1500L),
                    travelMode = intent.getStringExtra(EXTRA_TRAVEL_MODE).orEmpty().ifBlank { "walk" },
                    maxDistanceM = intent.getLongExtra(EXTRA_MAX_DISTANCE_M, 0L),
                    minDeposit = intent.getLongExtra(EXTRA_MIN_DEPOSIT, 0L),
                    minReward = intent.getLongExtra(EXTRA_MIN_REWARD, 0L),
                    minBounty = intent.getLongExtra(EXTRA_MIN_BOUNTY, 1L),
                    twofaScheme = intent.getStringExtra(EXTRA_TWOFA_SCHEME).orEmpty().ifBlank { "bip340" },
                    twofaPubkey = intent.getStringExtra(EXTRA_TWOFA_PUBKEY) ?: "",
                    twofaCredentialId = intent.getStringExtra(EXTRA_TWOFA_CREDENTIAL_ID) ?: "",
                    twofaRpId = intent.getStringExtra(EXTRA_TWOFA_RP_ID).orEmpty().ifBlank { "bitaid" },
                    twofaDerivationPath = intent.getStringExtra(EXTRA_TWOFA_DERIVATION_PATH) ?: "",
                    callerDeposit = intent.getLongExtra(EXTRA_CALLER_DEPOSIT, 100_000L),
                    callerBounty = intent.getLongExtra(EXTRA_CALLER_BOUNTY, 300_000L),
                    callerIntervenerPct = intent.getIntExtra(EXTRA_CALLER_INTERVENER_PCT, 70).coerceIn(50, 90),
                    callerCapturePct = intent.getIntExtra(EXTRA_CALLER_CAPTURE_PCT, 50).coerceIn(0, 50),
                    callerReward = intent.getLongExtra(EXTRA_CALLER_REWARD, 600_000L),
                    callerSeatClass = intent.getStringExtra(EXTRA_CALLER_SEAT_CLASS) ?: "",
                )
                consecutiveQuickFails = 0
                wantOnDuty.set(true)
                val fromBoot = intent.getBooleanExtra(EXTRA_RESTORED_AFTER_BOOT, false)
                restoredAfterBoot = fromBoot
                saveBootResumeConfig(cfg)
                BitaidState.markT1(role)
                BitaidState.update { it.copy(warning = null) }
                val manualLoc = intent.getBooleanExtra(EXTRA_MANUAL_LOC, false)
                promoteForeground(
                    if (fromBoot) "Restoring Bitaid after restart ($role)..." else "Starting Tor ($role)...",
                    fromBoot = fromBoot,
                )
                acquireWakeLock()
                if (role == "responder" && !manualLoc) {
                    startDutyLocationUpdates()
                } else {
                    stopDutyLocationUpdates()
                }
                livenessTask?.cancel(false)
                livenessTask = worker.scheduleAtFixedRate(
                    { BitaidState.checkHomeNodeStaleness() },
                    20L,
                    20L,
                    TimeUnit.SECONDS,
                )
                worker.execute { startTorAndRole(cfg) }
            }
            ACTION_TRIGGER_SOS -> {
                val kind = intent.getStringExtra(EXTRA_TRIGGER_KIND).orEmpty().ifBlank { "lockscreen_notif" }
                val silent = intent.getBooleanExtra(EXTRA_SILENT_DURESS, false)
                handleSosTrigger(kind, silentDuress = silent)
            }
            ACTION_CALLER_HIGH_RATE_GPS -> {
                acquireWakeLock(30 * 60 * 1000L)
                cancelIdleKeepaliveAlarm()
                startDutyLocationUpdates(highRate = true)
            }
            ACTION_IDLE_KEEPALIVE -> {
                val st = BitaidState.snapshot.status
                if (wantOnDuty.get() && (st == ServiceStatus.ON_DUTY || st == ServiceStatus.CALLER_READY)) {
                    // Brief 5 s wake so Tor/gossip can flush its 4-min keepalive ping during deep Doze.
                    acquireWakeLock(5_000L)
                    scheduleIdleKeepaliveAlarm()
                }
            }
            ACTION_STOP -> {
                wantOnDuty.set(false)
                pendingRelaunch = null
                restoredAfterBoot = false
                clearBootResumeConfig()
                cancelIdleKeepaliveAlarm()
                stopVolumeFlipDetector()
                stopDutyLocationUpdates()
                stopBatteryDutySession("off_duty")
                NativeBridge.sendOffDuty()
                if (BitaidState.inCase) {
                    // an accepted case is not dropped: its vote is owed and its pay is collected, and
                    // the role exits after that; the case screen and any ballot stay up meanwhile
                    BitaidState.update {
                        it.copy(statusDetail = "Going off duty after this case: its vote and payout finish first")
                    }
                } else {
                    BitaidState.update {
                        it.copy(
                            status = ServiceStatus.OFF_DUTY,
                            statusDetail = "Going off duty...",
                            alert = null,
                            pendingTwoFa = null,
                            ballotDue = null,
                        )
                    }
                }
            }
        }
        return START_NOT_STICKY
    }

    private fun faultAndStop(reason: String) {
        wantOnDuty.set(false)
        pendingRelaunch = null
        BitaidState.update {
            it.copy(
                status = ServiceStatus.FAULT,
                statusDetail = reason,
                alert = null,
                ballotDue = null,
            )
        }
        updateNotification("FAULT: $reason")
        releaseWakeLock()
        stopSelf()
    }

    private fun startTorAndRole(cfg: RoleLaunchConfig) {
        BitaidState.update {
            it.copy(
                status = ServiceStatus.BOOTSTRAPPING_TOR,
                statusDetail = "Bootstrapping in-process Arti Tor...",
            )
        }
        val stateDir = File(noBackupFilesDir, "arti/state").absolutePath
        val cacheDir = File(cacheDir, "arti/cache").absolutePath
        val err = NativeBridge.startTor(stateDir, cacheDir)
        if (err.isNotEmpty()) {
            faultAndStop("Tor failed: $err")
            return
        }
        BitaidState.markT2TorReady()
        NativeBridge.setTorDormant(false)
        // Renew circuits on role start so stale links from a prior role are never carried over.
        NativeBridge.torNetworkChanged()
        launchRole(cfg)
    }

    private fun launchRole(cfg: RoleLaunchConfig) {
        if (!wantOnDuty.get()) {
            finishOffDuty()
            return
        }
        val store = secretStore ?: run {
            faultAndStop("The secure store cannot be opened")
            return
        }
        val identityHex = try {
            store.getOrCreateIdentityHex(cfg.nodeName)
        } catch (e: Exception) {
            faultAndStop("Identity key unreadable: ${e.message}")
            return
        }
        val rpcUrl = try {
            store.getRpcUrl()
        } catch (e: Exception) {
            faultAndStop("RPC credentials unreadable: ${e.message}")
            return
        }

        val settings = JSONObject().apply {
            put("HOME", filesDir.absolutePath)
            put("BITAID_RPC", rpcUrl)
            put("BITAID_WALLET", cfg.wallet)
            put("BITAID_REPLY_MIN", "900")
            // Boot auto-resume may reuse the saved escrow but never funds a new one (paid action).
            if (restoredAfterBoot) put("BITAID_NO_AUTO_FUND", "1")
            put("BITAID_SAT_SCALE", cfg.satScale.ifBlank { "1" })
            put("BITAID_TIME_SCALE", cfg.timeScale.ifBlank { "1" })
            if (cfg.bondColdKey.isNotBlank()) {
                put("BITAID_BOND_COLD_KEY", cfg.bondColdKey.trim())
            }
            if (cfg.bondColdOrigin.isNotBlank()) {
                put("BITAID_BOND_COLD_ORIGIN", cfg.bondColdOrigin.trim())
            }
            if (cfg.coreKey.isNotBlank()) {
                put("BITAID_CHAIN", "core")
                put("BITAID_CORE_KEY", cfg.coreKey.trim())
                val isPairedHome = getSharedPreferences("bitaid_ui_prefs", Context.MODE_PRIVATE)
                    .getBoolean("phone_paired", false)
                if (isPairedHome) {
                    put("BITAID_OWN_CORE", "1")
                    if (cfg.bondColdKey.isNotBlank()) {
                        put("BITAID_BOND_HOME_KEY", cfg.coreKey.trim())
                    }
                }
                if (cfg.peerOnion.isNotBlank()) {
                    put("BITAID_CORE_PEER", cfg.peerOnion.trim())
                }
                if (cfg.tipSources.isNotBlank()) {
                    put("BITAID_TIP_SOURCES", cfg.tipSources.trim())
                }
                if (cfg.anchor.isNotBlank()) {
                    put("BITAID_ANCHOR", cfg.anchor.trim())
                }
            }
        }

        val args = JSONArray().apply {
            put("bitaid-node")
            put("--role"); put(cfg.role)
            put("--name"); put(cfg.nodeName)
            put("--secret"); put(identityHex)
            if (cfg.pool.isNotBlank()) {
                put("--pool"); put(cfg.pool)
            }
            if (cfg.peerOnion.isNotBlank()) {
                put("--peer"); put(cfg.peerOnion)
            }
            if (cfg.coreKey.isNotBlank() && cfg.tipSources.isNotBlank()) {
                val seenPeers = mutableSetOf(cfg.peerOnion.trim())
                for (item in cfg.tipSources.split(',')) {
                    val addr = item.substringAfter('@', "").trim()
                    if (addr.isNotEmpty() && seenPeers.add(addr)) {
                        put("--peer"); put(addr)
                    }
                }
            }
            if (cfg.lat != null && cfg.lon != null) {
                put("--lat"); put(cfg.lat.toString())
                put("--lon"); put(cfg.lon.toString())
                if (cfg.posAtSecs > 0L && cfg.posAccuracyM >= 0f && cfg.posAccuracyM.isFinite()) {
                    put("--pos-at"); put(cfg.posAtSecs.toString())
                    put("--pos-accuracy-m"); put(cfg.posAccuracyM.toString())
                }
            }
            put("--exit-after"); put("86400")
            put("--settle-wait"); put("1800")
            if (cfg.role == "responder") {
                // a payee broadcasts its own payouts once attested, rather than relying on the caller
                // still being online (it may have stopped waiting, or lost its connection)
                put("--broadcast")
                put("--ask-accept")
                put("--ask-vote")
                if (cfg.reachM > 0L) {
                    put("--reach-m"); put(cfg.reachM.toString())
                }
                put("--mode"); put(cfg.travelMode.ifBlank { "walk" })
                if (cfg.twofaPubkey.isNotBlank()) {
                    put("--twofa-scheme"); put(cfg.twofaScheme.trim().lowercase().ifBlank { "bip340" })
                    put("--twofa-pubkey"); put(cfg.twofaPubkey.trim())
                    if (cfg.twofaCredentialId.isNotBlank()) {
                        put("--twofa-credential-id"); put(cfg.twofaCredentialId.trim())
                    }
                    if (cfg.twofaRpId.isNotBlank()) {
                        put("--twofa-rp-id"); put(cfg.twofaRpId.trim())
                    }
                    if (cfg.twofaDerivationPath.isNotBlank()) {
                        put("--twofa-derivation-path"); put(cfg.twofaDerivationPath.trim())
                    }
                } else if (cfg.autoAccept && cfg.maxDistanceM > 0L) {
                    put("--auto-accept")
                    put("--max-distance-m"); put(cfg.maxDistanceM.toString())
                }
                if (cfg.minDeposit > 0L) {
                    put("--min-deposit"); put(cfg.minDeposit.toString())
                }
                if (cfg.minReward > 0L) {
                    put("--min-reward"); put(cfg.minReward.toString())
                }
                if (cfg.minBounty > 0L) {
                    put("--min-bounty"); put(cfg.minBounty.toString())
                }
            } else {
                put("--ask-alert")
                put("--deposit"); put(cfg.callerDeposit.toString())
                put("--bounty"); put(cfg.callerBounty.toString())
                put("--intervener-pct"); put(cfg.callerIntervenerPct.toString())
                put("--capture-share-pct"); put(cfg.callerCapturePct.coerceIn(0, 50).toString())
                // 20 s ranking window (capped stretch 60 s, §5.2): closes early only once max_signers
                // established responders accept; otherwise waits out the window, ranks all accepts
                // (labor -> ETA band -> bond -> hash), seats top N, and puts the rest on standby.
                put("--window"); put("20")
                put("--reward"); put(cfg.callerReward.toString())
                // Advanced, off by default: one restricted seat class (§5.2). The node refuses a
                // malformed or over-cap class before registering.
                if (SEAT_CLASS_RE.matches(cfg.callerSeatClass)) {
                    put("--seat-class"); put(cfg.callerSeatClass)
                }
            }
        }

        BitaidState.update {
            it.copy(
                status = ServiceStatus.CONNECTING,
                statusDetail = if (cfg.role == "responder") "Connecting to Core & chain over Tor..." else "Preparing caller...",
            )
        }
        updateNotification(if (cfg.role == "responder") "Connecting over Tor..." else "Preparing caller...")
        roleStartedAtMs = System.currentTimeMillis()

        val err = NativeBridge.startRole(
            settings.toString(),
            args.toString(),
            object : EventCallback {
                override fun onEvent(json: String) {
                    // (an exit clears the case from the state, so how it stood is read first)
                    val before = BitaidState.snapshot
                    val type = BitaidState.applyNativeEvent(json)
                    when (type) {
                        "Listening" -> {
                            ringingCaseId = null
                            payoutQueue?.peekNextForReclaim()?.let { NativeBridge.setPayoutAddress("", it) }
                            BitaidState.markT3Ready("responder")
                            startBatteryDutySession()
                            // Release continuous wakelock once idle; AlarmManager wakes briefly every 4 min.
                            releaseWakeLock()
                            // Back to low-power duty location: after a case the role restarts into
                            // Listening, but GPS stayed at the 5 s high rate from the alert (field test
                            // 2026-12-05: the tablet drained ~4 %/h idle after a case).
                            startDutyLocationUpdates(highRate = false)
                            scheduleIdleKeepaliveAlarm()
                            updateNotification(
                                if (restoredAfterBoot) "Bitaid restored after restart — on duty"
                                else "On duty — listening for alerts",
                            )
                        }
                        "ReadyToAlert" -> {
                            BitaidState.markT3Ready("caller")
                            startVolumeFlipDetector()
                            startCallerWarmLocationUpdates()
                            releaseWakeLock()
                            scheduleIdleKeepaliveAlarm()
                            updateNotification(
                                if (restoredAfterBoot) "Bitaid restored after restart — SOS ready"
                                else "Caller ready — SOS armed",
                            )
                        }
                        "CallerActive" -> {
                            BitaidState.markT4Event("caller_active")
                            cancelIdleKeepaliveAlarm()
                            acquireWakeLock(30 * 60 * 1000L)
                            stopVolumeFlipDetector()
                            startDutyLocationUpdates(highRate = true)
                            updateNotification("Emergency active — help requested")
                        }
                        "AlertIncoming" -> {
                            cancelIdleKeepaliveAlarm()
                            acquireWakeLock(10 * 60 * 1000L)
                            startDutyLocationUpdates(highRate = true)
                        }
                        "Alert" -> {
                            BitaidState.markT4Event("alert_received")
                            cancelIdleKeepaliveAlarm()
                            acquireWakeLock(10 * 60 * 1000L)
                            // Grab a fresh high-accuracy GPS fix right away while responder reviews alert.
                            startDutyLocationUpdates(highRate = true)
                            val offSince = screenOffSinceMs
                            val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
                            val screenOff = !pm.isInteractive || offSince != null
                            val offSecs = if (offSince != null) {
                                ((SystemClock.elapsedRealtime() - offSince).coerceAtLeast(0L)) / 1000L
                            } else {
                                0L
                            }
                            BitaidState.recordM4Metric(
                                "alert_delivery screen_off=$screenOff screen_off_secs=$offSecs"
                            )
                            val alertObj = runCatching { JSONObject(json) }.getOrNull()
                            val alertCaseId = alertObj?.optString("case", "").orEmpty()
                            val distM = if (alertObj != null && alertObj.has("distance_m") && !alertObj.isNull("distance_m")) {
                                alertObj.optInt("distance_m")
                            } else {
                                null
                            }
                            val posAge = if (alertObj != null && alertObj.has("position_age_secs") && !alertObj.isNull("position_age_secs")) {
                                alertObj.optLong("position_age_secs")
                            } else {
                                null
                            }
                            val isApprox = alertObj == null || !alertObj.has("target_lat") || alertObj.isNull("target_lat")
                            postAlertNotification(
                                caseId = alertCaseId,
                                distanceM = distM,
                                positionAgeSecs = posAge,
                                approximate = isApprox,
                            )
                        }
                        "BondNeedsFunding" -> {
                            // The bond is the user's to fund from their own wallet: show where and how much.
                            runCatching {
                                val o = JSONObject(json)
                                val addr = o.optString("address")
                                val sats = o.optLong("sats")
                                val fallbackHeight = o.optLong("fallback_height")
                                val fallbackDesc = o.optString("fallback_descriptor")
                                val note = "[app] Fund your responder bond: send $sats sats to $addr (fallback height $fallbackHeight)"
                                BitaidState.update { cur ->
                                    cur.copy(
                                        statusDetail = "Waiting for your bond: $sats sats to $addr",
                                        bondNeedsFunding = BondFundingPrompt(addr, sats, fallbackHeight, fallbackDesc),
                                        logs = (cur.logs + note).takeLast(300),
                                    )
                                }
                                updateNotification("Fund your bond to go on duty — $sats sats")
                            }
                        }
                        "AlertWithdrawn" -> {
                            ringingCaseId = null
                            EmergencyAlarm.stop(this@BitaidService)
                            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
                            nm.cancel(ALERT_NOTIF_ID)
                            runCatching {
                                val cid = JSONObject(json).optString("case")
                                if (cid.isNotEmpty()) payoutQueue?.releaseCase(cid)
                            }
                        }
                        "AlertPassed" -> {
                            runCatching {
                                val cid = JSONObject(json).optString("case")
                                if (cid.isNotEmpty()) payoutQueue?.releaseCase(cid)
                            }
                        }
                        "TwoFaSignRequired" -> {
                            acquireWakeLock(60_000L)
                            updateNotification("Tap your security key or 2FA device")
                        }
                        "SeatStatus" -> {
                            // PR #56: reserve payout address at roster v0 ("seated"), NEVER at Accept;
                            // release unused address on "released"/"standby" so indices are never burned.
                            runCatching {
                                val obj = JSONObject(json)
                                val cid = obj.optString("case")
                                val st = obj.optString("status").lowercase()
                                if (cid.isNotEmpty()) {
                                    when (st) {
                                        "seated" -> {
                                            val q = payoutQueue
                                            if (q != null) {
                                                val addr = q.reserveForCase(cid)
                                                if (!addr.isNullOrBlank()) {
                                                    NativeBridge.setPayoutAddress(cid, addr)
                                                }
                                                val snap = q.snapshot()
                                                // Stage next unused address as wildcard for any future auto-accept
                                                snap.nextAddress?.let { NativeBridge.setPayoutAddress("", it) }
                                                if (snap.needsRefill) {
                                                    val note = "[app] Payout address queue low (${snap.unusedCount} left) — refill via Home Node when convenient"
                                                    BitaidState.update { cur -> cur.copy(logs = (cur.logs + note).takeLast(300)) }
                                                }
                                            }
                                        }
                                        "released", "standby" -> payoutQueue?.releaseCase(cid)
                                    }
                                }
                            }
                        }
                        "Check" -> {
                            // Purge settled payout address from the phone once settlement/payout confirms.
                            runCatching {
                                val obj = JSONObject(json)
                                val ok = obj.optBoolean("ok", false)
                                val what = obj.optString("what").lowercase()
                                val detail = obj.optString("detail")
                                if (ok && (what.contains("settle") || what.contains("payout"))) {
                                    val cid = obj.optString("case").ifEmpty {
                                        BitaidState.snapshot.activeOffer?.caseId
                                            ?: BitaidState.snapshot.ballotDue?.caseId
                                            ?: detail.take(64).trim()
                                    }
                                    if (cid.isNotEmpty()) payoutQueue?.markSettledAndPurge(cid)
                                }
                            }
                        }
                        "AutoAccepted" -> {
                            val distM = try {
                                JSONObject(json).optInt("max_distance_m", 0)
                            } catch (_: Exception) {
                                0
                            }
                            postAutoAcceptedNotification(distM)
                            updateNotification("Accepted automatically (within $distM m)")
                        }
                        "Location" -> {
                            ringingCaseId = null
                            updateNotification("Responding — location verified")
                            // Switch to high-rate GPS while en route so Q5 arrival fires promptly.
                            startDutyLocationUpdates(highRate = true)
                        }
                        "BallotDue" -> {
                            val bp = BitaidState.snapshot.ballotDue
                            postBallotNotification(bp?.remainingSecs ?: 0L, reminder = false)
                            updateNotification("Incident report open: tap to file it")
                        }
                        "SceneResolved" -> {
                            val bp = BitaidState.snapshot.ballotDue
                            if (bp != null) {
                                postBallotNotification(bp.remainingSecs, reminder = false)
                                updateNotification("Case resolved — submit your Incident report")
                            }
                            // Caller side: stop local recording cleanly after a 30 s post-resolution
                            // tail so the final segment flushes into the single BCAEN commitment.
                            if (BitaidState.snapshot.callerActiveCase != null) {
                                worker.schedule(
                                    { RecordingService.stop(applicationContext) },
                                    30L,
                                    TimeUnit.SECONDS,
                                )
                            }
                        }
                        "BallotTick" -> {
                            val tickCase = try {
                                JSONObject(json).optString("case")
                            } catch (_: Exception) {
                                ""
                            }
                            val remSecs = try {
                                JSONObject(json).optLong("remaining_secs", 0L)
                            } catch (_: Exception) {
                                0L
                            }
                            val bp = BitaidState.snapshot.ballotDue
                            if (bp != null && bp.resolved && bp.caseId == tickCase &&
                                remSecs in 1L..(3L * 3600L) &&
                                ballotReminderSentForCase != tickCase
                            ) {
                                ballotReminderSentForCase = tickCase
                                postBallotNotification(remSecs, reminder = true)
                            }
                        }
                        "BallotClosed" -> {
                            cancelBallotNotification()
                            updateNotification("Incident report window closed")
                        }
                        "Warning" -> updateNotification("WARNING: Core proof failed — signing off")
                        "Fatal" -> {
                            wantOnDuty.set(false)
                            pendingRelaunch = null
                            stopVolumeFlipDetector()
                            updateNotification("Node fault — stopped")
                            releaseWakeLock()
                            stopSelf()
                        }
                        "RoleExited" -> {
                            val pending = pendingRelaunch
                            if (pending != null && wantOnDuty.get()) {
                                pendingRelaunch = null
                                worker.execute { launchRole(pending) }
                                return
                            }
                            val code = try {
                                JSONObject(json).optInt("code", 1)
                            } catch (_: Exception) {
                                1
                            }
                            if (!wantOnDuty.get() || cfg.role != "responder" || BitaidState.snapshot.status == ServiceStatus.FAULT) {
                                endAlertRecording(before)
                                finishOffDuty()
                                return
                            }
                            val ranMs = System.currentTimeMillis() - roleStartedAtMs
                            if (code != 0 && ranMs < QUICK_FAIL_MS) {
                                consecutiveQuickFails += 1
                                if (consecutiveQuickFails >= MAX_QUICK_FAILS) {
                                    faultAndStop("Responder exited repeatedly (code $code)")
                                    return
                                }
                                val backoffMs = 2_000L shl (consecutiveQuickFails - 1)
                                worker.schedule({ launchRole(cfg) }, backoffMs, TimeUnit.MILLISECONDS)
                            } else {
                                consecutiveQuickFails = 0
                                worker.execute { launchRole(cfg) }
                            }
                        }
                    }
                }
            },
        )
        if (err == "role still running") {
            // Previous role is still winding down; wait for RoleExited rather than faulting.
            pendingRelaunch = cfg
            BitaidState.update {
                it.copy(
                status = ServiceStatus.CONNECTING,
                statusDetail = if (BitaidState.inCase) {
                    "Back on duty once the current case's vote and payout finish"
                } else {
                    "Waiting for the previous session to finish..."
                },
            )
            }
            return
        }
        if (err.isNotEmpty()) {
            faultAndStop("Refused to start role: $err")
        }
    }

    /** A recording ends with its alert only if the caller is safe: cancelled, or resolved. An alert that nobody
     *  accepted ends after seconds, and a node fault can end one at any time; the phone may then be the only
     *  witness, so it records on until the caller stops it. */
    private fun endAlertRecording(before: AppSnapshot) {
        if (before.callerCancelling || before.callerResolved) {
            RecordingService.stop(applicationContext)
            return
        }
        val rec = BitaidState.snapshot.recording
        if (!rec.active || rec.test || before.callerActiveCase == null) return
        val why = if (before.callerResponders == 0) "Nobody accepted your alert." else "Your alert has ended."
        BitaidState.update {
            it.copy(
                keptRecordingNote = why,
                logs = (it.logs + "[rec] the alert ended unresolved; recording goes on").takeLast(200),
            )
        }
    }

    private fun finishOffDuty() {
        cancelIdleKeepaliveAlarm()
        stopVolumeFlipDetector()
        stopDutyLocationUpdates()
        stopBatteryDutySession("off_duty")
        NativeBridge.setTorDormant(true)
        BitaidState.update {
            if (it.status == ServiceStatus.FAULT) it
            else it.copy(status = ServiceStatus.OFF_DUTY, statusDetail = "Off duty", alert = null, ballotDue = null)
        }
        // A role restored after a restart that then stopped must not look armed: the foreground
        // notification goes with stopSelf(), so leave a visible one saying it is not running.
        if (restoredAfterBoot) {
            val snap = BitaidState.snapshot
            val why = if (snap.status == ServiceStatus.FAULT) snap.statusDetail.removePrefix("FATAL: ") else "Bitaid stopped after restart."
            runCatching {
                val pi = PendingIntent.getActivity(
                    this,
                    17,
                    Intent(this, MainActivity::class.java).apply { flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP },
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
                )
                val notif = NotificationCompat.Builder(this, CHANNEL_ALERT)
                    .setContentTitle("Bitaid is not running")
                    .setContentText(why)
                    .setStyle(NotificationCompat.BigTextStyle().bigText(why))
                    .setSmallIcon(android.R.drawable.ic_dialog_alert)
                    .setPriority(NotificationCompat.PRIORITY_HIGH)
                    .setAutoCancel(true)
                    .setContentIntent(pi)
                    .build()
                (getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager).notify(NOTIF_ID + 7, notif)
            }
            restoredAfterBoot = false
        }
        releaseWakeLock()
        stopSelf()
    }

    private fun registerFilteredNetworkCallback() {
        val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        connectivityManager = cm
        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val handle = network.networkHandle
                val prev = lastNetworkHandle
                lastNetworkHandle = handle
                if (prev != null && prev != handle && wantOnDuty.get()) {
                    worker.execute { NativeBridge.torNetworkChanged() }
                }
            }
        }
        networkCallback = cb
        cm.registerDefaultNetworkCallback(cb)
    }

    private fun promoteForeground(text: String, fromBoot: Boolean = false) {
        val hasFine = ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_FINE_LOCATION) == PackageManager.PERMISSION_GRANTED
        val hasCoarse = ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_COARSE_LOCATION) == PackageManager.PERMISSION_GRANTED
        val hasBgLoc = Build.VERSION.SDK_INT < Build.VERSION_CODES.Q ||
            ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_BACKGROUND_LOCATION) == PackageManager.PERMISSION_GRANTED
        val canUseLocFgs = (hasFine || hasCoarse) && (!fromBoot || hasBgLoc)
        val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            if (canUseLocFgs) {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE or ServiceInfo.FOREGROUND_SERVICE_TYPE_LOCATION
            } else {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            }
        } else {
            0
        }
        try {
            ServiceCompat.startForeground(this, NOTIF_ID, buildNotification(text), fgsType)
        } catch (_: SecurityException) {
            // Android 14/15 boot fallback: start as specialUse only if location FGS is restricted.
            val fallbackType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            } else {
                0
            }
            ServiceCompat.startForeground(this, NOTIF_ID, buildNotification(text), fallbackType)
        }
    }

    private fun saveBootResumeConfig(cfg: RoleLaunchConfig) {
        val obj = JSONObject().apply {
            put("role", cfg.role)
            put("name", cfg.nodeName)
            put("peer", cfg.peerOnion)
            put("core_key", cfg.coreKey)
            put("tip_sources", cfg.tipSources)
            put("anchor", cfg.anchor)
            put("bond_cold_key", cfg.bondColdKey)
            put("bond_cold_origin", cfg.bondColdOrigin)
            put("wallet", cfg.wallet)
            put("pool", cfg.pool)
            put("sat_scale", cfg.satScale)
            put("time_scale", cfg.timeScale)
            put("has_loc", cfg.lat != null && cfg.lon != null)
            if (cfg.lat != null && cfg.lon != null) {
                put("lat", cfg.lat)
                put("lon", cfg.lon)
            }
            put("auto_accept", cfg.autoAccept)
            put("reach_m", cfg.reachM)
            put("travel_mode", cfg.travelMode)
            put("max_distance_m", cfg.maxDistanceM)
            put("min_deposit", cfg.minDeposit)
            put("min_reward", cfg.minReward)
            put("min_bounty", cfg.minBounty)
            put("twofa_scheme", cfg.twofaScheme)
            put("twofa_pubkey", cfg.twofaPubkey)
            put("twofa_credential_id", cfg.twofaCredentialId)
            put("twofa_rp_id", cfg.twofaRpId)
            put("twofa_derivation_path", cfg.twofaDerivationPath)
            put("caller_deposit", cfg.callerDeposit)
            put("caller_bounty", cfg.callerBounty)
            put("caller_intervener_pct", cfg.callerIntervenerPct)
            put("caller_capture_pct", cfg.callerCapturePct.coerceIn(0, 50))
            put("caller_reward", cfg.callerReward)
            put("caller_seat_class", cfg.callerSeatClass)
        }
        getSharedPreferences("bitaid_ui_prefs", Context.MODE_PRIVATE)
            .edit()
            .putString(PREF_BOOT_RESUME_CONFIG, obj.toString())
            .apply()
    }

    private fun clearBootResumeConfig() {
        getSharedPreferences("bitaid_ui_prefs", Context.MODE_PRIVATE)
            .edit()
            .remove(PREF_BOOT_RESUME_CONFIG)
            .apply()
    }

    private fun updateNotification(text: String) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIF_ID, buildNotification(text))
    }

    private fun buildNotification(text: String): Notification {
        val pi = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val builder = NotificationCompat.Builder(this, CHANNEL_DUTY)
            .setContentTitle("Bitaid (Signet)")
            .setContentText(text)
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setOngoing(true)
            .setContentIntent(pi)
        if (BitaidState.snapshot.status == ServiceStatus.CALLER_READY) {
            // Open MainActivity directly (its visible 3 s Cancel countdown). A service PendingIntent
            // that then calls startActivity is a notification "trampoline", which Android 12+
            // (targetSdk 31+) blocks silently, so the tap would do nothing.
            val sosIntent = Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
                putExtra(MainActivity.EXTRA_LOCKSCREEN_SOS, true)
                putExtra(MainActivity.EXTRA_SOS_TRIGGER_KIND, "lockscreen_notif")
                putExtra(MainActivity.EXTRA_SOS_TOKEN, MainActivity.SOS_TOKEN)
            }
            val sosPi = PendingIntent.getActivity(
                this,
                15,
                sosIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            builder
                .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
                .addAction(
                    NotificationCompat.Action.Builder(
                        android.R.drawable.ic_dialog_alert,
                        "SOS",
                        sosPi,
                    ).setAuthenticationRequired(false).build(),
                )
        }
        return builder.build()
    }

    private fun startVolumeFlipDetector() {
        if (volumeFlipDetector != null) return
        volumeFlipDetector = VolumeFlipSosDetector(applicationContext) {
            handleSosTrigger("vol_up_double_flip", silentDuress = false)
        }.also { it.start() }
    }

    private fun stopVolumeFlipDetector() {
        volumeFlipDetector?.stop()
        volumeFlipDetector = null
    }

    private fun handleSosTrigger(kind: String, silentDuress: Boolean) {
        val snap = BitaidState.snapshot
        if (snap.status != ServiceStatus.CALLER_READY || snap.callerSending) {
            BitaidState.update {
                it.copy(logs = (it.logs + "[telemetry] sos_repeat_ignored kind=$kind").takeLast(200))
            }
            return
        }
        if (silentDuress) {
            // Silent duress (4c): no visible UI change; log telemetry, start neutral local recording,
            // and raise the alert directly with the freshest last-known fix.
            stopVolumeFlipDetector()
            val line = "[telemetry] sos_trigger=$kind touch_to_fire_ms=0 abandoned_before=0"
            BitaidState.update {
                it.copy(
                    callerSending = true,
                    keptRecordingNote = "",
                    duressEntered = false,
                    logs = (it.logs + line).takeLast(200),
                )
            }
            RecordingService.start(applicationContext, snap.callerActiveCase.orEmpty())
            startDutyLocationUpdates(highRate = true)
            val loc = bestLastKnownLocation()
            if (loc != null) {
                val ageS = ((SystemClock.elapsedRealtimeNanos() - loc.elapsedRealtimeNanos).coerceAtLeast(0L)) / 1_000_000_000L
                NativeBridge.sendRaiseAlert(true, loc.latitude, loc.longitude)
                if (ageS > 120L || loc.accuracy > 100f) {
                    val ageLabel = if (ageS >= 3600L) "${ageS / 3600L}h" else if (ageS >= 60L) "${ageS / 60L}m" else "${ageS}s"
                    NativeBridge.sendCallerUpdate(
                        "note",
                        "Approximate location (±${loc.accuracy.toInt()} m, $ageLabel old) — GPS updating live…",
                    )
                }
            } else {
                NativeBridge.sendRaiseAlert(false, 0.0, 0.0)
                NativeBridge.sendCallerUpdate(
                    "note",
                    "No GPS fix yet — updating live as soon as GPS locks…",
                )
            }
            return
        }
        // Visible lock-screen / volume-flip trigger (4a / 4b): open MainActivity over lock screen.
        // - lockscreen_notif opens the visible 3 s Cancel countdown (never fires silently on a pocket tap).
        // - vol_up_double_flip dispatches immediately, with a 3 s direct fallback if Android 10+/MIUI
        //   silently drops the background activity start.
        val uiIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
            putExtra(MainActivity.EXTRA_LOCKSCREEN_SOS, true)
            putExtra(MainActivity.EXTRA_SOS_TRIGGER_KIND, kind)
            putExtra(MainActivity.EXTRA_SOS_TOKEN, MainActivity.SOS_TOKEN)
        }
        val started = runCatching { startActivity(uiIntent) }.isSuccess
        if (kind == "lockscreen_notif") {
            return
        }
        if (!started) {
            handleSosTrigger(kind, silentDuress = true)
            return
        }
        Handler(Looper.getMainLooper()).postDelayed({
            val s = BitaidState.snapshot
            if (s.status == ServiceStatus.CALLER_READY && !s.callerSending) {
                BitaidState.update {
                    it.copy(logs = (it.logs + "[sos] screen did not open for $kind; sending directly").takeLast(200))
                }
                handleSosTrigger(kind, silentDuress = true)
            }
        }, 3_000L)
    }

    private fun bestLastKnownLocation(): Location? {
        val hasFine = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.ACCESS_FINE_LOCATION,
        ) == PackageManager.PERMISSION_GRANTED
        val hasCoarse = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.ACCESS_COARSE_LOCATION,
        ) == PackageManager.PERMISSION_GRANTED
        if (!hasFine && !hasCoarse) return null
        val lm = getSystemService(Context.LOCATION_SERVICE) as? LocationManager ?: return null
        val providers = buildList {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) add(LocationManager.FUSED_PROVIDER)
            if (hasFine) add(LocationManager.GPS_PROVIDER)
            add(LocationManager.NETWORK_PROVIDER)
        }
        var best: Location? = null
        for (p in providers) {
            val loc = runCatching { lm.getLastKnownLocation(p) }.getOrNull() ?: continue
            if (best == null || loc.elapsedRealtimeNanos > best.elapsedRealtimeNanos) {
                best = loc
            }
        }
        return best
    }

    private fun postAlertNotification(
        caseId: String,
        distanceM: Int?,
        positionAgeSecs: Long?,
        approximate: Boolean = false,
    ) {
        val pi = PendingIntent.getActivity(
            this,
            1,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val approxPrefix = if (approximate) "Approx. " else "About "
        val body = when {
            distanceM != null && (positionAgeSecs ?: 0L) >= 120L -> {
                val mins = (positionAgeSecs ?: 0L) / 60L
                "${approxPrefix}$distanceM m from where you were $mins min ago — tap to review"
            }
            distanceM != null -> "${approxPrefix}$distanceM m away — tap to accept or decline"
            else -> "Tap to review and accept or decline"
        }
        val notif = NotificationCompat.Builder(this, CHANNEL_ALERT)
            .setContentTitle("Incoming Bitaid Alert")
            .setContentText(body)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setPriority(NotificationCompat.PRIORITY_MAX)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setAutoCancel(true)
            .setContentIntent(pi)
            .setFullScreenIntent(pi, true)
            .build()
        // Idempotent per case: a second Alert update (exact distance after early approximate ring)
        // updates the notification text without restarting EmergencyAlarm or double-logging.
        val isNewAlarm = caseId.isBlank() || ringingCaseId != caseId
        if (isNewAlarm) {
            ringingCaseId = caseId.ifBlank { null }
            EmergencyAlarm.start(this)
            BitaidState.recordM4Metric("ringing at ${System.currentTimeMillis()}")
        }
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(ALERT_NOTIF_ID, notif)
    }

    private fun postAutoAcceptedNotification(maxDistanceM: Int) {
        val pi = PendingIntent.getActivity(
            this,
            3,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val body = if (maxDistanceM > 0) {
            "Emergency within $maxDistanceM m — open for exact location"
        } else {
            "Emergency accepted automatically — open for exact location"
        }
        val notif = NotificationCompat.Builder(this, CHANNEL_ALERT)
            .setContentTitle("Accepted automatically")
            .setContentText(body)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setAutoCancel(true)
            .setContentIntent(pi)
            .build()
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(ALERT_NOTIF_ID, notif)
    }

    private fun postBallotNotification(remainingSecs: Long, reminder: Boolean = false) {
        val pi = PendingIntent.getActivity(
            this,
            2,
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP
                putExtra(MainActivity.EXTRA_OPEN_EMERGENCY, true)
            },
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val timeHint = if (remainingSecs >= 3600L) {
            val hrs = remainingSecs / 3600L
            val mins = (remainingSecs % 3600L) / 60L
            "About ${hrs}h ${mins}m left to submit your Incident report"
        } else if (remainingSecs > 0L) {
            val mins = remainingSecs / 60L
            val secs = remainingSecs % 60L
            if (mins > 0L) "About ${mins}m ${secs}s left to submit your Incident report" else "About ${secs}s left to submit"
        } else {
            "Tap to open and submit your Incident report"
        }
        val title = if (reminder) "Reminder: Incident report due soon" else "Case resolved — Incident report"
        val notif = NotificationCompat.Builder(this, CHANNEL_ALERT)
            .setContentTitle(title)
            .setContentText(timeHint)
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_REMINDER)
            .setAutoCancel(true)
            .setContentIntent(pi)
            .build()
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(BALLOT_NOTIF_ID, notif)
    }

    private fun cancelBallotNotification() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.cancel(BALLOT_NOTIF_ID)
    }

    private fun createChannels() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_DUTY, "Bitaid On-Duty Service", NotificationManager.IMPORTANCE_LOW)
        )
        nm.createNotificationChannel(
            NotificationChannel(CHANNEL_ALERT, "Bitaid Emergency Alerts", NotificationManager.IMPORTANCE_HIGH)
        )
    }

    private fun acquireWakeLock(timeoutMs: Long = 120_000L) {
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        val wl = wakeLock ?: pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "bitaid:duty").apply {
            setReferenceCounted(false)
        }.also { wakeLock = it }
        runCatching { wl.acquire(timeoutMs) }
    }

    private fun releaseWakeLock() {
        wakeLock?.let { if (it.isHeld) runCatching { it.release() } }
        wakeLock = null
    }

    private fun idleKeepalivePendingIntent(): PendingIntent = PendingIntent.getService(
        this,
        16,
        Intent(this, BitaidService::class.java).apply { action = ACTION_IDLE_KEEPALIVE },
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    private fun scheduleIdleKeepaliveAlarm() {
        val am = getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
        val triggerAt = SystemClock.elapsedRealtime() + 4 * 60 * 1000L
        val pi = idleKeepalivePendingIntent()
        runCatching {
            val canExact = Build.VERSION.SDK_INT < Build.VERSION_CODES.S || am.canScheduleExactAlarms()
            if (canExact) {
                am.setExactAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pi)
            } else {
                am.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, triggerAt, pi)
            }
        }
    }

    private fun cancelIdleKeepaliveAlarm() {
        val am = getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
        runCatching { am.cancel(idleKeepalivePendingIntent()) }
    }

    /**
     * Low-power warm location watch while CALLER_READY: network + passive only (no GPS radio),
     * every 3 min, so SOS always has a recent rough fix without overnight GPS drain.
     */
    private fun startCallerWarmLocationUpdates() {
        stopDutyLocationUpdates()
        val hasFine = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.ACCESS_FINE_LOCATION,
        ) == PackageManager.PERMISSION_GRANTED
        val hasCoarse = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.ACCESS_COARSE_LOCATION,
        ) == PackageManager.PERMISSION_GRANTED
        if (!hasFine && !hasCoarse) return
        val lm = getSystemService(Context.LOCATION_SERVICE) as LocationManager
        val listener = object : LocationListener {
            override fun onLocationChanged(loc: Location) {
                val ageMs = ((SystemClock.elapsedRealtimeNanos() - loc.elapsedRealtimeNanos).coerceAtLeast(0L)) / 1_000_000L
                val atSecs = ((System.currentTimeMillis() - ageMs).coerceAtLeast(0L)) / 1000L
                BitaidState.recordFix(loc.latitude, loc.longitude, loc.accuracy, atSecs)
            }
        }
        try {
            if (lm.isProviderEnabled(LocationManager.NETWORK_PROVIDER)) {
                lm.requestLocationUpdates(
                    LocationManager.NETWORK_PROVIDER,
                    180_000L,
                    50f,
                    listener,
                    Looper.getMainLooper(),
                )
            }
            if (hasFine && lm.isProviderEnabled(LocationManager.PASSIVE_PROVIDER)) {
                lm.requestLocationUpdates(
                    LocationManager.PASSIVE_PROVIDER,
                    120_000L,
                    25f,
                    listener,
                    Looper.getMainLooper(),
                )
            }
            locationManager = lm
            dutyLocationListener = listener
        } catch (_: SecurityException) {
        }
    }

    private fun startDutyLocationUpdates(highRate: Boolean = false) {
        stopDutyLocationUpdates()
        val hasFine = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.ACCESS_FINE_LOCATION,
        ) == PackageManager.PERMISSION_GRANTED
        val hasCoarse = ContextCompat.checkSelfPermission(
            this,
            Manifest.permission.ACCESS_COARSE_LOCATION,
        ) == PackageManager.PERMISSION_GRANTED
        if (!hasFine && !hasCoarse) return
        val lm = getSystemService(Context.LOCATION_SERVICE) as LocationManager
        val listener = object : LocationListener {
            override fun onLocationChanged(loc: Location) {
                val nowMs = SystemClock.elapsedRealtime()
                val isGpsLike = loc.provider == LocationManager.GPS_PROVIDER ||
                    (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S && loc.provider == LocationManager.FUSED_PROVIDER && loc.accuracy <= 50f)
                if (isGpsLike) {
                    lastGpsFixMs = nowMs
                    lastGpsAccuracyM = loc.accuracy
                } else if (highRate && (nowMs - lastGpsFixMs) < 30_000L && loc.accuracy > lastGpsAccuracyM) {
                    // During an active case, ignore coarser ±100 m network fixes when a fresh
                    // (< 30 s) GPS fix is already active so live tracks stay clean.
                    return
                }
                val ageMs = ((SystemClock.elapsedRealtimeNanos() - loc.elapsedRealtimeNanos).coerceAtLeast(0L)) / 1_000_000L
                val atSecs = ((System.currentTimeMillis() - ageMs).coerceAtLeast(0L)) / 1000L
                // A fix that shows movement ends "stationary since fix" at once, without waiting for
                // the significant-motion sensor (which can lag a walk or a smooth drive).
                val moved = (loc.hasSpeed() && loc.speed > 0.7f) || (lastFixLat.isFinite() && lastFixLon.isFinite() && run {
                    val d = FloatArray(1)
                    android.location.Location.distanceBetween(lastFixLat, lastFixLon, loc.latitude, loc.longitude, d)
                    d[0] > maxOf(loc.accuracy, 15f)
                })
                lastFixMoving = moved
                if (moved) stationarySinceFix = false
                lastFixLat = loc.latitude
                lastFixLon = loc.longitude
                lastFixAccM = loc.accuracy
                lastFixAtSecs = atSecs
                BitaidState.recordFix(loc.latitude, loc.longitude, loc.accuracy, atSecs)
                NativeBridge.sendPosition(
                    loc.latitude,
                    loc.longitude,
                    loc.accuracy,
                    atSecs,
                    stationarySinceFix,
                )
            }
        }
        try {
            if (highRate) {
                stationarySinceFix = false
                // High-rate GPS while reviewing an alert, en route, or active caller (5 s fused/GPS).
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S &&
                    lm.isProviderEnabled(LocationManager.FUSED_PROVIDER)
                ) {
                    lm.requestLocationUpdates(
                        LocationManager.FUSED_PROVIDER,
                        5_000L,
                        0f,
                        listener,
                        Looper.getMainLooper(),
                    )
                }
                if (hasFine && lm.isProviderEnabled(LocationManager.GPS_PROVIDER)) {
                    lm.requestLocationUpdates(
                        LocationManager.GPS_PROVIDER,
                        5_000L,
                        0f,
                        listener,
                        Looper.getMainLooper(),
                    )
                }
                if (lm.isProviderEnabled(LocationManager.NETWORK_PROVIDER)) {
                    lm.requestLocationUpdates(
                        LocationManager.NETWORK_PROVIDER,
                        15_000L,
                        0f,
                        listener,
                        Looper.getMainLooper(),
                    )
                }
            } else {
                // Idle responder on duty: low-power network + passive only (no continuous GPS radio),
                // plus hardware significant-motion trigger to wake GPS briefly when moving.
                if (lm.isProviderEnabled(LocationManager.NETWORK_PROVIDER)) {
                    lm.requestLocationUpdates(
                        LocationManager.NETWORK_PROVIDER,
                        180_000L,
                        50f,
                        listener,
                        Looper.getMainLooper(),
                    )
                }
                if (hasFine && lm.isProviderEnabled(LocationManager.PASSIVE_PROVIDER)) {
                    lm.requestLocationUpdates(
                        LocationManager.PASSIVE_PROVIDER,
                        120_000L,
                        25f,
                        listener,
                        Looper.getMainLooper(),
                    )
                }
                armSignificantMotionGpsBurst()
            }
            locationManager = lm
            dutyLocationListener = listener
        } catch (_: SecurityException) {
        }
    }

    private fun armSignificantMotionGpsBurst() {
        cancelSignificantMotion()
        val sm = getSystemService(Context.SENSOR_SERVICE) as? SensorManager ?: return
        val sig = sm.getDefaultSensor(Sensor.TYPE_SIGNIFICANT_MOTION) ?: return
        val listener = object : TriggerEventListener() {
            override fun onTrigger(event: TriggerEvent?) {
                motionTriggerListener = null
                stationarySinceFix = false
                if (!wantOnDuty.get() || BitaidState.snapshot.status != ServiceStatus.ON_DUTY) return
                // User started moving while on duty: run a 45 s high-accuracy GPS burst to refresh
                // position & H3 cells, then return to low-power idle + re-arm significant motion.
                acquireWakeLock(50_000L)
                startDutyLocationUpdates(highRate = true)
                motionBurstStopTask?.cancel(false)
                motionBurstStopTask = worker.schedule(
                    {
                        if (wantOnDuty.get() && BitaidState.snapshot.status == ServiceStatus.ON_DUTY) {
                            startDutyLocationUpdates(highRate = false)
                            releaseWakeLock()
                        }
                    },
                    45L,
                    TimeUnit.SECONDS,
                )
            }
        }
        motionSensorManager = sm
        motionTriggerListener = listener
        val armed = runCatching { sm.requestTriggerSensor(listener, sig) }.getOrDefault(false)
        if (armed && !lastFixMoving) {
            // Re-armed after a burst that ended on a timer: count as stationary only if the last fix
            // showed the phone still, otherwise the next fix or the sensor decides.
            stationarySinceFix = true
            val lat = lastFixLat
            val lon = lastFixLon
            val acc = lastFixAccM
            val atSecs = lastFixAtSecs
            if (lat.isFinite() && lon.isFinite() && atSecs > 0L) {
                NativeBridge.sendPosition(lat, lon, acc, atSecs, true)
            }
        } else if (armed) {
            stationarySinceFix = false
        } else {
            motionTriggerListener = null
            stationarySinceFix = false
        }
    }

    private fun cancelSignificantMotion() {
        stationarySinceFix = false
        motionBurstStopTask?.cancel(false)
        motionBurstStopTask = null
        val l = motionTriggerListener ?: return
        val sm = motionSensorManager
        val sig = sm?.getDefaultSensor(Sensor.TYPE_SIGNIFICANT_MOTION)
        if (sm != null && sig != null) {
            runCatching { sm.cancelTriggerSensor(l, sig) }
        }
        motionTriggerListener = null
    }

    private fun stopDutyLocationUpdates() {
        cancelSignificantMotion()
        dutyLocationListener?.let { l ->
            try {
                locationManager?.removeUpdates(l)
            } catch (_: Exception) {
            }
        }
        dutyLocationListener = null
    }

    private fun registerScreenReceiver() {
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        if (!pm.isInteractive) {
            screenOffSinceMs = SystemClock.elapsedRealtime()
        }
        val rec = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                when (intent?.action) {
                    Intent.ACTION_SCREEN_OFF -> {
                        if (screenOffSinceMs == null) {
                            screenOffSinceMs = SystemClock.elapsedRealtime()
                        }
                    }
                    Intent.ACTION_SCREEN_ON -> {
                        screenOffSinceMs = null
                    }
                }
            }
        }
        val filter = IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_OFF)
            addAction(Intent.ACTION_SCREEN_ON)
        }
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                registerReceiver(rec, filter, Context.RECEIVER_NOT_EXPORTED)
            } else {
                @Suppress("DEPRECATION")
                registerReceiver(rec, filter)
            }
            screenReceiver = rec
        }
    }

    private fun readBatterySnapshot(): Triple<Int, Int, Boolean> {
        val bm = getSystemService(Context.BATTERY_SERVICE) as BatteryManager
        val pct = bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)
        val uah = bm.getIntProperty(BatteryManager.BATTERY_PROPERTY_CHARGE_COUNTER)
        val sticky = runCatching { registerReceiver(null, IntentFilter(Intent.ACTION_BATTERY_CHANGED)) }.getOrNull()
        val status = sticky?.getIntExtra(BatteryManager.EXTRA_STATUS, -1) ?: -1
        val charging = status == BatteryManager.BATTERY_STATUS_CHARGING || status == BatteryManager.BATTERY_STATUS_FULL
        return Triple(pct, uah, charging)
    }

    private fun startBatteryDutySession() {
        if (dutyBatteryStartMs != 0L) return
        val (pct, uah, charging) = readBatterySnapshot()
        dutyBatteryStartMs = SystemClock.elapsedRealtime()
        dutyBatteryStartPct = pct
        dutyBatteryStartUah = uah
        BitaidState.recordM4Metric("battery_duty_start pct=$pct charge_uah=$uah charging=$charging")
        batteryCheckpointTask?.cancel(false)
        batteryCheckpointTask = worker.scheduleAtFixedRate(
            { logBatteryCheckpoint("hourly") },
            60L,
            60L,
            TimeUnit.MINUTES,
        )
    }

    private fun logBatteryCheckpoint(tag: String) {
        val startMs = dutyBatteryStartMs
        if (startMs == 0L) return
        val elapsedMin = ((SystemClock.elapsedRealtime() - startMs).coerceAtLeast(1L)) / 60_000.0
        val (pct, uah, charging) = readBatterySnapshot()
        val deltaPct = if (dutyBatteryStartPct >= 0 && pct >= 0) dutyBatteryStartPct - pct else 0
        val estPer24h = if (elapsedMin >= 1.0) deltaPct * (1440.0 / elapsedMin) else 0.0
        val deltaMah = if (dutyBatteryStartUah != Int.MIN_VALUE && uah != Int.MIN_VALUE && dutyBatteryStartUah > 0 && uah > 0) {
            (dutyBatteryStartUah - uah) / 1000.0
        } else {
            Double.NaN
        }
        val mahStr = if (deltaMah.isFinite()) "%.1f".format(deltaMah) else "n/a"
        BitaidState.recordM4Metric(
            "battery_duty tag=$tag duration_min=%.1f start_pct=$dutyBatteryStartPct now_pct=$pct delta_pct=$deltaPct est_pct_per_24h=%.2f delta_mah=$mahStr charging=$charging"
                .format(elapsedMin, estPer24h)
        )
    }

    private fun stopBatteryDutySession(tag: String) {
        if (dutyBatteryStartMs != 0L) {
            logBatteryCheckpoint(tag)
            dutyBatteryStartMs = 0L
        }
        batteryCheckpointTask?.cancel(false)
        batteryCheckpointTask = null
        livenessTask?.cancel(false)
        livenessTask = null
    }

    override fun onDestroy() {
        cancelIdleKeepaliveAlarm()
        stopVolumeFlipDetector()
        stopBatteryDutySession("destroy")
        screenReceiver?.let { runCatching { unregisterReceiver(it) } }
        screenReceiver = null
        EmergencyAlarm.stop(this)
        wantOnDuty.set(false)
        pendingRelaunch = null
        stopDutyLocationUpdates()
        NativeBridge.sendOffDuty()
        NativeBridge.setTorDormant(true)
        networkCallback?.let { connectivityManager?.unregisterNetworkCallback(it) }
        releaseWakeLock()
        worker.shutdownNow()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        const val ACTION_START_RESPONDER = "com.bitaid.app.START_RESPONDER"
        const val ACTION_START_CALLER = "com.bitaid.app.START_CALLER"
        const val ACTION_STOP = "com.bitaid.app.STOP"
        const val ACTION_TRIGGER_SOS = "com.bitaid.app.TRIGGER_SOS"
        const val ACTION_CALLER_HIGH_RATE_GPS = "com.bitaid.app.CALLER_HIGH_RATE_GPS"
        const val ACTION_IDLE_KEEPALIVE = "com.bitaid.app.IDLE_KEEPALIVE"

        const val EXTRA_TRIGGER_KIND = "trigger_kind"
        const val EXTRA_SILENT_DURESS = "silent_duress"
        const val EXTRA_RESTORED_AFTER_BOOT = "restored_after_boot"
        const val PREF_BOOT_RESUME_CONFIG = "boot_resume_config"

        const val EXTRA_NAME = "name"
        const val EXTRA_PEER = "peer"
        const val EXTRA_CORE_KEY = "core_key"
        const val EXTRA_TIP_SOURCES = "tip_sources"
        const val EXTRA_ANCHOR = "anchor"
        const val EXTRA_BOND_COLD_KEY = "bond_cold_key"
        const val EXTRA_BOND_COLD_ORIGIN = "bond_cold_origin"
        const val EXTRA_WALLET = "wallet"
        const val EXTRA_POOL = "pool"
        const val EXTRA_SAT_SCALE = "sat_scale"
        const val EXTRA_TIME_SCALE = "time_scale"
        const val EXTRA_HAS_LOC = "has_loc"
        const val EXTRA_MANUAL_LOC = "manual_loc"
        const val EXTRA_LAT = "lat"
        const val EXTRA_LON = "lon"
        const val EXTRA_POS_AT = "pos_at"
        const val EXTRA_POS_ACCURACY_M = "pos_accuracy_m"
        const val EXTRA_AUTO_ACCEPT = "auto_accept"
        const val EXTRA_REACH_M = "reach_m"
        const val EXTRA_TRAVEL_MODE = "travel_mode"
        const val EXTRA_MAX_DISTANCE_M = "max_distance_m"
        const val EXTRA_MIN_DEPOSIT = "min_deposit"
        const val EXTRA_MIN_REWARD = "min_reward"
        const val EXTRA_MIN_BOUNTY = "min_bounty"
        const val EXTRA_TWOFA_SCHEME = "twofa_scheme"
        const val EXTRA_TWOFA_PUBKEY = "twofa_pubkey"
        const val EXTRA_TWOFA_CREDENTIAL_ID = "twofa_credential_id"
        const val EXTRA_TWOFA_RP_ID = "twofa_rp_id"
        const val EXTRA_TWOFA_DERIVATION_PATH = "twofa_derivation_path"
        const val EXTRA_CALLER_DEPOSIT = "caller_deposit"
        const val EXTRA_CALLER_BOUNTY = "caller_bounty"
        const val EXTRA_CALLER_INTERVENER_PCT = "caller_intervener_pct"
        const val EXTRA_CALLER_CAPTURE_PCT = "caller_capture_pct"
        const val EXTRA_CALLER_REWARD = "caller_reward"
        const val EXTRA_CALLER_SEAT_CLASS = "caller_seat_class"
        /** COUNT:MIN_BOND_SATS:MIN_LABOR, e.g. 1:3000000:0 */
        val SEAT_CLASS_RE = Regex("^[1-9]\\d{0,1}:\\d{1,15}:\\d{1,9}$")

        private const val CHANNEL_DUTY = "bitaid_duty"
        const val CHANNEL_ALERT = "bitaid_alert"
        private const val NOTIF_ID = 1001
        private const val ALERT_NOTIF_ID = 1002
        private const val BALLOT_NOTIF_ID = 1003
        private const val QUICK_FAIL_MS = 10_000L
        private const val MAX_QUICK_FAILS = 3
    }
}
