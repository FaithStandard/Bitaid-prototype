package com.bitaid.app

import android.os.SystemClock
import org.json.JSONObject
import java.io.File
import java.io.FileWriter
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.CopyOnWriteArrayList

enum class ServiceStatus {
    OFF_DUTY,
    BOOTSTRAPPING_TOR,
    CONNECTING,
    ON_DUTY,
    CALLER_READY,
    ACTIVE_CASE,
    FAULT,
}

data class AlertPrompt(
    val caseId: String,
    val cell: String,
    val deposit: Long,
    val reward: Long,
    val bounty: Long,
    val intervenerPct: Int = 70,
    val distanceM: Int? = null,
    val positionAgeSecs: Long? = null,
    val myLat: Double? = null,
    val myLon: Double? = null,
    val targetLat: Double? = null,
    val targetLon: Double? = null,
    val windowSecs: Long = 0L,
    val receivedAtMs: Long = System.currentTimeMillis(),
)

data class VerifiedLocation(
    val caseId: String,
    val lat: Double,
    val lon: Double,
)

data class BallotPrompt(
    val caseId: String,
    val seats: Int,
    val mySeat: Int,
    val remainingBlocks: Int = 0,
    val remainingSecs: Long = 0L,
    val receivedAtMs: Long = System.currentTimeMillis(),
    val resolved: Boolean = false,
)

data class BondFundingPrompt(
    val address: String,
    val sats: Long,
    val fallbackHeight: Long,
    val fallbackDescriptor: String = "",
)

data class CheckLine(
    val node: String,
    val what: String,
    val ok: Boolean,
    val detail: String,
)

data class ActiveCaseOffer(
    val caseId: String,
    val deposit: Long,
    val bounty: Long,
    val reward: Long,
    val intervenerPct: Int = 70,
)

data class CoordChatMsg(
    val sender: String,
    val text: String,
    val atMs: Long = System.currentTimeMillis(),
)

data class SceneCallMsg(
    val sender: String,
    val kind: String,
    val body: String,
    val atMs: Long = System.currentTimeMillis(),
)

data class SceneStillMsg(
    val sender: String,
    val camera: String,
    val atSecs: Long,
    val sha256: String,
    val jpegB64: String,
)

data class SceneVoiceMsg(
    val sender: String,
    val secs: Int,
    val sha256: String,
    val audioB64: String,
    val atMs: Long = System.currentTimeMillis(),
)

data class SeatPosMsg(
    val sender: String,
    val lat: Double,
    val lon: Double,
    val accuracyM: Float,
    val atSecs: Long,
)

data class CloserStandbyOffer(
    val caseId: String,
    val standbyPubkey: String,
    val etaBand: Int,
    val confirmed: Boolean,
)

data class TwoFaPrompt(
    val caseId: String,
    val kind: String,
    val scheme: String = "bip340",
    val digestHex: String,
    val displayText: String,
    val credentialId: String = "",
    val rpId: String = "bitaid",
    val signerRequestJson: String = "",
    val receivedAtMs: Long = System.currentTimeMillis(),
)

data class RecordingState(
    val active: Boolean = false,
    val modeLabel: String = "",
    val error: String? = null,
    val folderName: String = "",
    val segmentsCompleted: Int = 0,
    val chunksUploaded: Int = 0,
    val chunksPending: Int = 0,
    val merkleRoot: String = "",
    /** a test recording from Settings: no alert, nothing sent */
    val test: Boolean = false,
    val startedAtMs: Long = 0L,
    /** what the last test recording showed, one finding per line */
    val testResult: String = "",
)

data class PoolHealthRow(
    val keyGeneration: Int,
    val epoch: Int,
    val purpose: String,
    val preferred: Int,
    val fallback: Int,
    val sampleSize: Int,
    val fallbackShare: Double?,
)

data class PoolGenTrend(
    val keyGeneration: Int,
    val latestEpoch: Int,
    val rollingFallbackShare: Double?,
    val sampleInWindow: Int,
    val fallbackInWindow: Int,
    val trend: String,
    val insurerWarning: Boolean,
)

data class PoolHealthSnapshot(
    val preferredState: String = "unknown",
    val preferredDetail: String = "Nothing received from the pool yet.",
    val fallbackState: String = "unknown",
    val fallbackDetail: String = "Nothing received about the backup committee yet.",
    val stallExitState: String = "unknown",
    val stallExitLabel: String = "Not known yet",
    val committeeActive: Int? = null,
    val committeeThreshold: Int? = null,
    val committeeTotal: Int? = null,
    val needsRefreshBeforeNextAlert: Boolean = false,
    val ordinaryIncidentIntact: Boolean = true,
    val recoveryFallbackHeight: Long? = null,
    val blocksUntilRecovery: Long? = null,
    val recoveryNote: String = "Wallet recovery maturity unknown. Early cooperative withdrawal still requires the pool.",
    val hasData: Boolean = false,
    val totalSpends: Int = 0,
    val rows: List<PoolHealthRow> = emptyList(),
    val generations: List<PoolGenTrend> = emptyList(),
    val caveats: List<String> = DEFAULT_CAVEATS,
) {
    companion object {
        private val DEFAULT_CAVEATS = listOf(
            "Using the backup proves neither a fault in the pool nor a dishonest member.",
            "If the whole pool is down, there may be no payments to count.",
            "A pool taken over by dishonest members may give no warning here.",
            "Withdrawal tests are not counted here.",
            "Withdrawing early still needs the pool, until your wallet's own recovery time arrives.",
        )

        fun emptyUnknown(): PoolHealthSnapshot = PoolHealthSnapshot()

        private fun normalizeAvailability(raw: String): String = when (raw.lowercase(Locale.US)) {
            "available" -> "available"
            "unavailable" -> "unavailable"
            else -> "unknown"
        }

        fun fromJson(raw: String): PoolHealthSnapshot {
            return runCatching {
                val obj = JSONObject(raw)
                val bd = obj.optJSONObject("backup_doors")
                val rowsArr = obj.optJSONArray("rows")
                val rows = buildList {
                    if (rowsArr != null) {
                        for (i in 0 until rowsArr.length()) {
                            val r = rowsArr.optJSONObject(i) ?: continue
                            val share = if (r.has("fallback_share") && !r.isNull("fallback_share")) {
                                r.optDouble("fallback_share")
                            } else {
                                null
                            }
                            add(
                                PoolHealthRow(
                                    keyGeneration = r.optInt("key_generation", 0),
                                    epoch = r.optInt("epoch", 0),
                                    purpose = r.optString("purpose", ""),
                                    preferred = r.optInt("preferred", 0),
                                    fallback = r.optInt("fallback", 0),
                                    sampleSize = r.optInt("sample_size", 0),
                                    fallbackShare = share?.takeIf { it.isFinite() },
                                ),
                            )
                        }
                    }
                }
                val gensArr = obj.optJSONArray("generations")
                val gens = buildList {
                    if (gensArr != null) {
                        for (i in 0 until gensArr.length()) {
                            val g = gensArr.optJSONObject(i) ?: continue
                            val share = if (g.has("rolling_fallback_share") && !g.isNull("rolling_fallback_share")) {
                                g.optDouble("rolling_fallback_share")
                            } else {
                                null
                            }
                            add(
                                PoolGenTrend(
                                    keyGeneration = g.optInt("key_generation", 0),
                                    latestEpoch = g.optInt("latest_epoch", 0),
                                    rollingFallbackShare = share?.takeIf { it.isFinite() },
                                    sampleInWindow = g.optInt("sample_in_window", 0),
                                    fallbackInWindow = g.optInt("fallback_in_window", 0),
                                    trend = g.optString("trend", "no_data"),
                                    insurerWarning = g.optBoolean("insurer_warning", false),
                                ),
                            )
                        }
                    }
                }
                val cavArr = obj.optJSONArray("caveats")
                val caveats = if (cavArr != null && cavArr.length() > 0) {
                    buildList {
                        for (i in 0 until cavArr.length()) {
                            val s = cavArr.optString(i).trim()
                            if (s.isNotEmpty()) add(s)
                        }
                    }.ifEmpty { DEFAULT_CAVEATS }
                } else {
                    DEFAULT_CAVEATS
                }
                val totalSpends = obj.optInt("total_spends", 0)
                PoolHealthSnapshot(
                    preferredState = normalizeAvailability(bd?.optString("preferred", "unknown") ?: "unknown"),
                    preferredDetail = bd?.optString("preferred_detail", "Nothing received from the pool yet.") ?: "Nothing received from the pool yet.",
                    fallbackState = normalizeAvailability(bd?.optString("fallback", "unknown") ?: "unknown"),
                    fallbackDetail = bd?.optString("fallback_detail", "Nothing received about the backup committee yet.") ?: "Nothing received about the backup committee yet.",
                    stallExitState = bd?.optString("stall_exit_state", "unknown") ?: "unknown",
                    stallExitLabel = bd?.optString("stall_exit_label", "Not known yet") ?: "Not known yet",
                    committeeActive = bd?.takeIf { it.has("committee_active") && !it.isNull("committee_active") }?.optInt("committee_active"),
                    committeeThreshold = bd?.takeIf { it.has("committee_threshold") && !it.isNull("committee_threshold") }?.optInt("committee_threshold"),
                    committeeTotal = bd?.takeIf { it.has("committee_total") && !it.isNull("committee_total") }?.optInt("committee_total"),
                    needsRefreshBeforeNextAlert = bd?.optBoolean("needs_refresh_before_next_alert", false) ?: false,
                    ordinaryIncidentIntact = bd?.optBoolean("ordinary_incident_intact", true) ?: true,
                    recoveryFallbackHeight = bd?.takeIf { it.has("recovery_fallback_height") && !it.isNull("recovery_fallback_height") }?.optLong("recovery_fallback_height"),
                    blocksUntilRecovery = bd?.takeIf { it.has("blocks_until_recovery") && !it.isNull("blocks_until_recovery") }?.optLong("blocks_until_recovery"),
                    recoveryNote = bd?.optString("recovery_note", "Early cooperative withdrawal still requires the pool.") ?: "Early cooperative withdrawal still requires the pool.",
                    hasData = obj.optBoolean("has_data", false) && totalSpends > 0 && rows.isNotEmpty(),
                    totalSpends = totalSpends,
                    rows = rows,
                    generations = gens,
                    caveats = caveats,
                )
            }.getOrElse { emptyUnknown() }
        }
    }
}

data class AppSnapshot(
    val status: ServiceStatus = ServiceStatus.OFF_DUTY,
    val statusDetail: String = "Off duty",
    val lastProgress: String = "",
    val homeNodeLive: Boolean = true,
    val lastHomeNodeOkMs: Long = 0L,
    val warning: String? = null,
    val alert: AlertPrompt? = null,
    val pendingTwoFa: TwoFaPrompt? = null,
    val bondNeedsFunding: BondFundingPrompt? = null,
    val location: VerifiedLocation? = null,
    val activeOffer: ActiveCaseOffer? = null,
    val ballotDue: BallotPrompt? = null,
    val callerActiveCase: String? = null,
    val callerSentAtMs: Long = 0L,
    val callerResponders: Int = 0,
    val callerOnSceneCount: Int = 0,
    val onSceneRefusedNote: String? = null,
    val callerResolved: Boolean = false,
    val callerCancelling: Boolean = false,
    /** the alert ended without being cancelled or resolved, and this phone goes on recording: what to tell the caller */
    val keptRecordingNote: String = "",
    /** the duress PIN was typed: nothing on the caller's screen may show that the phone still records */
    val duressEntered: Boolean = false,
    /** SOS pressed, alert not out yet (GPS wait, sending). Blocks a second press and the auto re-arm. */
    val callerSending: Boolean = false,
    /** Sticky caller escrow-confirmation wait note (not overwritten by routine chain/gossip logs). */
    val callerWaitingNote: String = "",
    val callerUpdates: List<String> = emptyList(),
    val listeningHome: String = "",
    val listeningCells: Int = 0,
    val nodeAutoAcceptEnabled: Boolean? = null,
    val nodeAutoAcceptMaxM: Long = 0L,
    val seatStatus: String = "",
    val seatStatusDetail: String = "",
    val coordMessages: List<CoordChatMsg> = emptyList(),
    val sceneMessages: List<SceneCallMsg> = emptyList(),
    val sceneStills: List<SceneStillMsg> = emptyList(),
    val sceneVoices: List<SceneVoiceMsg> = emptyList(),
    val seatPositions: Map<String, SeatPosMsg> = emptyMap(),
    val sceneCallbackNumber: String? = null,
    val unitMembers: List<String> = emptyList(),
    val closerStandby: CloserStandbyOffer? = null,
    val fiatQuote: FiatQuote? = null,
    val offlineMap: OfflineMapState = OfflineMapState(),
    val recording: RecordingState = RecordingState(),
    val poolHealth: PoolHealthSnapshot = PoolHealthSnapshot.emptyUnknown(),
    val passed: Int = 0,
    val failed: Int = 0,
    val checks: List<CheckLine> = emptyList(),
    val logs: List<String> = emptyList(),
    val m4Metrics: List<String> = emptyList(),
)

/**
 * In-process observable state shared between `BitaidService` and `MainActivity`.
 */
object BitaidState {
    private const val MAX_CHECKS = 200
    private const val MAX_LOGS = 200
    private const val MAX_DIAG_SESSIONS = 5
    private val LAST_ANSWER_RE = Regex("last answer (\\d+) s ago")

    private val diagLock = Any()
    @Volatile
    private var diagFile: File? = null

    fun initDiagLog(filesDir: File) {
        synchronized(diagLock) {
            if (diagFile != null) return
            runCatching {
                val dir = File(filesDir, "diag").apply { mkdirs() }
                val ts = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
                val f = File(dir, "session-$ts.txt")
                diagFile = f
                val existing = dir.listFiles { it.isFile && it.name.startsWith("session-") && it.name.endsWith(".txt") }
                    ?.sortedByDescending { it.name }
                    .orEmpty()
                existing.drop(MAX_DIAG_SESSIONS).forEach { runCatching { it.delete() } }
            }
        }
    }

    private fun appendDiagLine(line: String) {
        val f = diagFile ?: return
        synchronized(diagLock) {
            runCatching {
                val ts = SimpleDateFormat("HH:mm:ss", Locale.US).format(Date())
                FileWriter(f, true).use { fw ->
                    fw.write("$ts $line\n")
                }
            }
        }
    }

    fun readPreviousSessionLog(filesDir: File, maxBytes: Int = 65_536): Pair<String, String>? {
        val curName = diagFile?.name
        val dir = File(filesDir, "diag")
        val prev = dir.listFiles { it.isFile && it.name.startsWith("session-") && it.name.endsWith(".txt") && it.name != curName && it.length() > 0L }
            ?.maxByOrNull { it.name }
            ?: return null
        return runCatching {
            val bytes = prev.readBytes()
            val text = if (bytes.size > maxBytes) {
                "...(truncated)\n" + String(bytes, bytes.size - maxBytes, maxBytes, Charsets.UTF_8)
            } else {
                String(bytes, Charsets.UTF_8)
            }
            prev.name to text
        }.getOrNull()
    }

    fun checkHomeNodeStaleness(maxAgeMs: Long = 70_000L) {
        val cur = snapshot
        val liveStatus = cur.status == ServiceStatus.ON_DUTY ||
            cur.status == ServiceStatus.CALLER_READY ||
            cur.status == ServiceStatus.ACTIVE_CASE
        if (!liveStatus || !cur.homeNodeLive) return
        val lastOk = cur.lastHomeNodeOkMs
        if (lastOk > 0L && (System.currentTimeMillis() - lastOk) > maxAgeMs) {
            update { s ->
                if (s.homeNodeLive && s.lastHomeNodeOkMs == lastOk) {
                    val detail = if (s.status == ServiceStatus.CALLER_READY) {
                        "Home node unreachable — SOS will be delayed"
                    } else {
                        "Home node unreachable — reconnecting…"
                    }
                    s.copy(homeNodeLive = false, statusDetail = detail)
                } else {
                    s
                }
            }
        }
    }

    private val lock = Any()
    private val listeners = CopyOnWriteArrayList<(AppSnapshot) -> Unit>()

    @Volatile
    private var acceptedAtMs: Long = 0L
    @Volatile
    var lastFixLat: Double = Double.NaN
        private set
    @Volatile
    var lastFixLon: Double = Double.NaN
        private set
    @Volatile
    var lastFixAccuracyM: Float = 999f
        private set
    @Volatile
    var lastFixAtSecs: Long = 0L
        private set

    fun recordFix(lat: Double, lon: Double, accuracyM: Float, atSecs: Long) {
        lastFixLat = lat
        lastFixLon = lon
        lastFixAccuracyM = accuracyM
        lastFixAtSecs = atSecs
    }

    // M4 cold-start timing marks (monotonic elapsedRealtime ms, matching scripts/cold_start.sh)
    @Volatile
    private var t0LaunchMs: Long = 0L
    @Volatile
    private var t1RoleStartMs: Long = 0L
    @Volatile
    private var t2TorReadyMs: Long = 0L
    @Volatile
    private var t3ReadyMs: Long = 0L
    @Volatile
    private var coldStartRole: String = ""
    @Volatile
    private var t4Logged: Boolean = false

    fun recordM4Metric(line: String) {
        val tagged = "[m4-measure] $line"
        appendDiagLine(tagged)
        update { cur ->
            cur.copy(
                m4Metrics = (cur.m4Metrics + tagged).takeLast(60),
                logs = (cur.logs + tagged).takeLast(MAX_LOGS),
            )
        }
    }

    fun markT0() {
        if (t0LaunchMs == 0L) {
            t0LaunchMs = SystemClock.elapsedRealtime()
        }
    }

    fun markT1(role: String) {
        val now = SystemClock.elapsedRealtime()
        if (t0LaunchMs == 0L) t0LaunchMs = now
        t1RoleStartMs = now
        t2TorReadyMs = 0L
        t3ReadyMs = 0L
        coldStartRole = role
        t4Logged = false
    }

    fun markT2TorReady() {
        val now = SystemClock.elapsedRealtime()
        t2TorReadyMs = now
        val torMs = if (t1RoleStartMs > 0L) now - t1RoleStartMs else 0L
        recordM4Metric("cold_start_T2 role=$coldStartRole tor_ready_ms=$torMs since_T0_ms=${now - t0LaunchMs}")
    }

    fun markT3Ready(role: String) {
        if (t3ReadyMs != 0L) return
        val now = SystemClock.elapsedRealtime()
        t3ReadyMs = now
        val t1Rel = if (t1RoleStartMs > 0L) t1RoleStartMs - t0LaunchMs else 0L
        val t2Rel = if (t2TorReadyMs > 0L) t2TorReadyMs - t0LaunchMs else 0L
        val t3Rel = now - t0LaunchMs
        val roleMs = if (t1RoleStartMs > 0L) now - t1RoleStartMs else 0L
        recordM4Metric("cold_start_T3 role=$role T1=+${t1Rel}ms T2=+${t2Rel}ms T3=+${t3Rel}ms role_to_ready_ms=$roleMs")
    }

    fun markT4Event(label: String) {
        if (t4Logged || t1RoleStartMs == 0L) return
        t4Logged = true
        val now = SystemClock.elapsedRealtime()
        val sinceReady = if (t3ReadyMs > 0L) now - t3ReadyMs else 0L
        recordM4Metric("cold_start_T4 role=$coldStartRole event=$label T4=+${now - t0LaunchMs}ms since_T3_ms=$sinceReady")
    }

    @Volatile
    var snapshot: AppSnapshot = AppSnapshot()
        private set

    fun addListener(l: (AppSnapshot) -> Unit) {
        listeners.add(l)
        l(snapshot)
    }

    fun removeListener(l: (AppSnapshot) -> Unit) {
        listeners.remove(l)
    }

    fun markAcceptedNow() {
        acceptedAtMs = System.currentTimeMillis()
        inCase = true
    }

    /** True from accepting a case until the role exits or a new listening round starts: the role
     *  then owes its vote and collects its pay, and going off duty waits for that. */
    @Volatile
    var inCase: Boolean = false
        private set

    fun update(transform: (AppSnapshot) -> AppSnapshot) {
        val next = synchronized(lock) {
            snapshot = transform(snapshot)
            snapshot
        }
        for (l in listeners) {
            l(next)
        }
    }

    fun applyNativeEvent(json: String): String {
        val obj = try {
            JSONObject(json)
        } catch (_: Exception) {
            return ""
        }
        val type = obj.optString("type", "")
        update { cur ->
            when (type) {
                "Log" -> {
                    val node = obj.optString("node")
                    val text = obj.optString("text")
                    val line = if (node.isEmpty()) text else "[$node] $text"
                    val nextWait = if (text.startsWith("Waiting for your escrow")) text else cur.callerWaitingNote
                    val lower = text.lowercase()
                    var live = cur.homeNodeLive
                    var lastOk = cur.lastHomeNodeOkMs
                    if (lower.contains("chain stats:")) {
                        val m = LAST_ANSWER_RE.find(lower)
                        if (m != null) {
                            val ageSecs = m.groupValues[1].toLongOrNull() ?: 999L
                            if (ageSecs <= 60L) {
                                live = true
                                lastOk = System.currentTimeMillis() - ageSecs * 1000L
                            } else {
                                live = false
                            }
                        } else if (lower.contains("last answer never")) {
                            live = false
                        }
                    } else if (
                        lower.contains("link closed") ||
                        lower.contains("disconnected") ||
                        lower.contains("unreachable") ||
                        lower.contains("connection refused") ||
                        lower.contains("connection reset") ||
                        lower.contains("broken pipe") ||
                        lower.contains("timed out")
                    ) {
                        live = false
                    } else if (
                        lower.contains("connected to ") ||
                        lower.contains("light answer") ||
                        lower.contains("chain tip ")
                    ) {
                        live = true
                        lastOk = System.currentTimeMillis()
                    }
                    appendDiagLine(line)
                    val nextDetail = when {
                        !live && cur.status == ServiceStatus.CALLER_READY -> "Home node unreachable — SOS will be delayed"
                        !live && (cur.status == ServiceStatus.ON_DUTY || cur.status == ServiceStatus.ACTIVE_CASE) -> "Home node unreachable — reconnecting…"
                        live && !cur.homeNodeLive && cur.status == ServiceStatus.CALLER_READY -> "Caller ready — trigger SOS to alert"
                        live && !cur.homeNodeLive && cur.status == ServiceStatus.ON_DUTY -> "On duty — listening on ${cur.listeningCells} cells (${cur.listeningHome})"
                        else -> cur.statusDetail
                    }
                    val refusedNote = if (text.contains("I'm here refused")) {
                        text.substringAfter("I'm here refused: ").let { r ->
                            if (r.startsWith("no GPS fix")) "No GPS fix yet" else r.replaceFirstChar { it.uppercase() }
                        }
                    } else {
                        cur.onSceneRefusedNote
                    }
                    cur.copy(
                        lastProgress = text,
                        homeNodeLive = live,
                        lastHomeNodeOkMs = lastOk,
                        statusDetail = nextDetail,
                        callerWaitingNote = nextWait,
                        onSceneRefusedNote = refusedNote,
                        logs = (cur.logs + line).takeLast(MAX_LOGS),
                    )
                }
                "Check" -> {
                    val c = CheckLine(
                        node = obj.optString("node"),
                        what = obj.optString("what"),
                        ok = obj.optBoolean("ok"),
                        detail = obj.optString("detail"),
                    )
                    val tag = if (c.ok) "PASS" else "FAIL"
                    appendDiagLine("[$tag] ${c.what}${if (c.detail.isNotBlank()) " (${c.detail})" else ""}")
                    cur.copy(
                        passed = cur.passed + if (c.ok) 1 else 0,
                        failed = cur.failed + if (c.ok) 0 else 1,
                        checks = (cur.checks + c).takeLast(MAX_CHECKS),
                    )
                }
                "Summary" -> {
                    val p = obj.optInt("passed")
                    val f = obj.optInt("failed")
                    val line = "[${obj.optString("node")}] summary: $p passed, $f failed"
                    cur.copy(
                        passed = p,
                        failed = f,
                        logs = (cur.logs + line).takeLast(MAX_LOGS),
                    )
                }
                "Fatal" -> {
                    inCase = false
                    val text = obj.optString("text")
                    cur.copy(
                        status = ServiceStatus.FAULT,
                        statusDetail = "FATAL: $text",
                        callerSending = false,
                        alert = null,
                        location = null,
                        ballotDue = null,
                        logs = (cur.logs + "[FATAL] $text").takeLast(MAX_LOGS),
                    )
                }
                "Warning" -> {
                    val text = obj.optString("text")
                    cur.copy(
                        warning = text,
                        logs = (cur.logs + "[WARN] $text").takeLast(MAX_LOGS),
                    )
                }
                "Listening" -> {
                    inCase = false
                    val home = obj.optString("home")
                    val cells = obj.optInt("cells")
                    cur.copy(
                        status = ServiceStatus.ON_DUTY,
                        statusDetail = "On duty — listening on $cells cells ($home)",
                        homeNodeLive = true,
                        lastHomeNodeOkMs = System.currentTimeMillis(),
                        // a new listening round: the last case's prompt and location are over
                        alert = null,
                        bondNeedsFunding = null,
                        location = null,
                        activeOffer = null,
                        ballotDue = null,
                        listeningHome = home,
                        listeningCells = cells,
                    )
                }
                "ListeningCells" -> {
                    val home = obj.optString("home")
                    val cells = obj.optInt("cells")
                    cur.copy(
                        listeningHome = home,
                        listeningCells = cells,
                    )
                }
                "SeatStatus" -> {
                    val cid = obj.optString("case")
                    val st = obj.optString("status")
                    val det = obj.optString("detail")
                    val line = "[app] seat: $st ($det)"
                    // released or on standby: no case to finish before going off duty
                    if (st == "released" || st == "standby") inCase = false
                    cur.copy(
                        seatStatus = st,
                        seatStatusDetail = det,
                        pendingTwoFa = cur.pendingTwoFa?.takeIf { it.caseId != cid },
                        location = if (st == "released") null else cur.location,
                        logs = (cur.logs + line).takeLast(MAX_LOGS),
                    )
                }
                "Alert" -> {
                    val dist = if (obj.has("distance_m") && !obj.isNull("distance_m")) obj.optInt("distance_m") else null
                    val posAge = if (obj.has("position_age_secs") && !obj.isNull("position_age_secs")) obj.optLong("position_age_secs") else null
                    val myLat = if (obj.has("my_lat") && !obj.isNull("my_lat")) obj.optDouble("my_lat") else null
                    val myLon = if (obj.has("my_lon") && !obj.isNull("my_lon")) obj.optDouble("my_lon") else null
                    val tLat = if (obj.has("target_lat") && !obj.isNull("target_lat")) obj.optDouble("target_lat") else null
                    val tLon = if (obj.has("target_lon") && !obj.isNull("target_lon")) obj.optDouble("target_lon") else null
                    cur.copy(
                        alert = AlertPrompt(
                            caseId = obj.optString("case"),
                            cell = obj.optString("cell"),
                            deposit = obj.optLong("deposit"),
                            reward = obj.optLong("reward"),
                            bounty = obj.optLong("bounty"),
                            intervenerPct = obj.optInt("intervener_pct", 70).coerceIn(0, 100),
                            distanceM = dist,
                            positionAgeSecs = posAge,
                            myLat = myLat,
                            myLon = myLon,
                            targetLat = tLat,
                            targetLon = tLon,
                            windowSecs = obj.optLong("window_secs", 0L),
                            receivedAtMs = System.currentTimeMillis(),
                        )
                    )
                }
                "AutoAccepted" -> {
                    markAcceptedNow()
                    val distM = obj.optInt("max_distance_m", 0)
                    val caseId = obj.optString("case")
                    val line = "[app] Auto-accepted alert ${caseId.take(8)} (within $distM m)"
                    cur.copy(
                        status = ServiceStatus.ACTIVE_CASE,
                        statusDetail = "Accepted automatically (within $distM m) — waiting for exact location",
                        alert = null,
                        activeOffer = ActiveCaseOffer(
                            caseId = caseId,
                            deposit = obj.optLong("deposit"),
                            bounty = obj.optLong("bounty"),
                            reward = obj.optLong("reward"),
                            intervenerPct = obj.optInt("intervener_pct", 70).coerceIn(0, 100),
                        ),
                        logs = (cur.logs + line).takeLast(MAX_LOGS),
                    )
                }
                "Location" -> {
                    val dt = if (acceptedAtMs > 0L) {
                        val s = (System.currentTimeMillis() - acceptedAtMs) / 1000.0
                        " (%.1f s after accept)".format(s)
                    } else {
                        ""
                    }
                    val locLine = "[app] Verified location arrived$dt"
                    cur.copy(
                        status = ServiceStatus.ACTIVE_CASE,
                        statusDetail = "Responding — location verified$dt",
                        location = VerifiedLocation(
                            caseId = obj.optString("case"),
                            lat = obj.optDouble("lat"),
                            lon = obj.optDouble("lon"),
                        ),
                        logs = (cur.logs + locLine).takeLast(MAX_LOGS),
                    )
                }
                "BallotDue" -> {
                    cur.copy(
                        ballotDue = BallotPrompt(
                            caseId = obj.optString("case"),
                            seats = obj.optInt("seats"),
                            mySeat = obj.optInt("my_seat"),
                            remainingBlocks = obj.optInt("remaining_blocks", 0),
                            remainingSecs = obj.optLong("remaining_secs", 0L),
                            receivedAtMs = System.currentTimeMillis(),
                        )
                    )
                }
                "BallotTick" -> {
                    val tickCase = obj.optString("case")
                    val bp = cur.ballotDue
                    if (bp != null && bp.caseId == tickCase) {
                        cur.copy(
                            ballotDue = bp.copy(
                                remainingBlocks = obj.optInt("remaining_blocks", bp.remainingBlocks),
                                remainingSecs = obj.optLong("remaining_secs", bp.remainingSecs),
                                receivedAtMs = System.currentTimeMillis(),
                            )
                        )
                    } else {
                        cur
                    }
                }
                "AlertWithdrawn" -> {
                    val cid = obj.optString("case")
                    val line = "[app] alert ${cid.take(8)} withdrawn (location check failed)"
                    cur.copy(
                        alert = if (cur.alert?.caseId == cid) null else cur.alert,
                        pendingTwoFa = if (cur.pendingTwoFa?.caseId == cid) null else cur.pendingTwoFa,
                        logs = (cur.logs + line).takeLast(MAX_LOGS),
                    )
                }
                "AlertPassed" -> {
                    // the role passed on this alert; if the app had already shown it as joined (an
                    // accept tapped after the joining window closed), undo that and say why
                    val passedCase = obj.optString("case")
                    val timedOut = obj.optBoolean("timed_out")
                    val wasShownJoined = cur.activeOffer?.caseId == passedCase
                    if (wasShownJoined) inCase = false
                    val line = if (timedOut) {
                        "[app] Alert ${passedCase.take(8)}: the caller's joining window closed before your accept"
                    } else {
                        "[app] Alert ${passedCase.take(8)} passed"
                    }
                    cur.copy(
                        alert = cur.alert?.takeIf { it.caseId != passedCase },
                        pendingTwoFa = cur.pendingTwoFa?.takeIf { it.caseId != passedCase },
                        activeOffer = cur.activeOffer?.takeIf { it.caseId != passedCase },
                        location = cur.location?.takeIf { !wasShownJoined },
                        status = if (wasShownJoined) ServiceStatus.ON_DUTY else cur.status,
                        statusDetail = if (wasShownJoined && timedOut) {
                            "Too late for that case: its joining window had closed. Still on duty."
                        } else {
                            cur.statusDetail
                        },
                        logs = (cur.logs + line).takeLast(MAX_LOGS),
                    )
                }
                "BallotClosed" -> {
                    val closedCase = obj.optString("case")
                    val keep = cur.ballotDue?.takeIf { it.caseId != closedCase }
                    val line = "[app] Ballot window closed for ${closedCase.take(8)}"
                    cur.copy(
                        ballotDue = keep,
                        logs = (cur.logs + line).takeLast(MAX_LOGS),
                    )
                }
                "ReadyToAlert" -> {
                    cur.copy(
                        status = ServiceStatus.CALLER_READY,
                        statusDetail = "Caller ready — trigger SOS to alert",
                        homeNodeLive = true,
                        lastHomeNodeOkMs = System.currentTimeMillis(),
                        callerSending = false,
                        callerWaitingNote = "",
                        callerActiveCase = null,
                        callerResponders = 0,
                        callerOnSceneCount = 0,
                        onSceneRefusedNote = null,
                        seatPositions = emptyMap(),
                        callerResolved = false,
                    )
                }
                "CallerActive" -> {
                    val cid = obj.optString("case")
                    val count = obj.optInt("responders", 0)
                    // Protect the caller's active case with the same inCase guard as responders
                    // so ACTION_STOP cannot tear down the role mid-settlement (PR #50 follow-up 1).
                    inCase = true
                    val sentAt = if (cur.callerActiveCase == cid && cur.callerSentAtMs > 0L) {
                        cur.callerSentAtMs
                    } else {
                        System.currentTimeMillis()
                    }
                    cur.copy(
                        status = ServiceStatus.ACTIVE_CASE,
                        statusDetail = if (cur.callerCancelling) {
                            if (count > 0) "Cancelled — paying arrival bounty to $count responder(s)" else "Cancelling alert..."
                        } else if (count > 0) {
                            "Help is coming ($count responder(s))"
                        } else {
                            "Alert sent — waiting for responders"
                        },
                        callerActiveCase = cid,
                        callerSending = false,
                        callerSentAtMs = sentAt,
                        callerResponders = count,
                    )
                }
                "CallerUpdate" -> {
                    val kind = obj.optString("kind")
                    val body = obj.optString("body")
                    val label = if (kind == "duress") "DURESS: $body" else body
                    val line = "[caller] ($kind) $body"
                    cur.copy(
                        callerUpdates = (cur.callerUpdates + label).takeLast(20),
                        logs = (cur.logs + line).takeLast(MAX_LOGS),
                    )
                }
                "CoordMessage" -> {
                    val sender = obj.optString("sender")
                    val text = obj.optString("text")
                    val line = "[coord:${sender.take(8)}] $text"
                    cur.copy(
                        coordMessages = (cur.coordMessages + CoordChatMsg(sender, text)).takeLast(60),
                        logs = (cur.logs + line).takeLast(MAX_LOGS),
                    )
                }
                "SceneMessage" -> {
                    val sender = obj.optString("sender")
                    val kind = obj.optString("kind")
                    val body = obj.optString("body")
                    if (kind == "still") {
                        val parsed = runCatching { JSONObject(body) }.getOrNull()
                        val cam = parsed?.optString("camera", "back").orEmpty().ifBlank { "back" }
                        val at = parsed?.optLong("at", System.currentTimeMillis() / 1000L) ?: (System.currentTimeMillis() / 1000L)
                        val sha = parsed?.optString("sha256", "").orEmpty()
                        val b64 = parsed?.optString("jpeg_b64", "").orEmpty()
                        if (b64.isNotEmpty()) {
                            val still = SceneStillMsg(sender, cam, at, sha, b64)
                            val line = "[scene:${sender.take(8)}] still ($cam, sha=${sha.take(12)})"
                            cur.copy(
                                sceneStills = (cur.sceneStills + still).takeLast(20),
                                logs = (cur.logs + line).takeLast(MAX_LOGS),
                            )
                        } else {
                            cur
                        }
                    } else if (kind == "voice") {
                        val parsed = runCatching { JSONObject(body) }.getOrNull()
                        val secs = parsed?.optInt("secs", 1) ?: 1
                        val sha = parsed?.optString("sha256", "").orEmpty()
                        val b64 = parsed?.optString("audio_b64", "").orEmpty()
                        if (b64.isNotEmpty()) {
                            val voice = SceneVoiceMsg(sender, secs, sha, b64)
                            val line = "[scene:${sender.take(8)}] voice (${secs}s, sha=${sha.take(12)})"
                            cur.copy(
                                sceneVoices = (cur.sceneVoices + voice).takeLast(20),
                                logs = (cur.logs + line).takeLast(MAX_LOGS),
                            )
                        } else {
                            cur
                        }
                    } else if (kind == "pos") {
                        val parsed = runCatching { JSONObject(body) }.getOrNull()
                        val la = parsed?.optDouble("lat", Double.NaN) ?: Double.NaN
                        val lo = parsed?.optDouble("lon", Double.NaN) ?: Double.NaN
                        val acc = parsed?.optDouble("accuracy_m", 25.0)?.toFloat() ?: 25f
                        val at = parsed?.optLong("at", System.currentTimeMillis() / 1000L)
                            ?: (System.currentTimeMillis() / 1000L)
                        if (la.isFinite() && lo.isFinite() && la in -90.0..90.0 && lo in -180.0..180.0) {
                            cur.copy(
                                seatPositions = cur.seatPositions + (sender to SeatPosMsg(sender, la, lo, acc, at)),
                            )
                        } else {
                            cur
                        }
                    } else if (kind == "callback") {
                        val num = body.trim()
                        val line = "[scene:${sender.take(8)}] shared callback number (off-Tor opt-in)"
                        cur.copy(
                            sceneCallbackNumber = num.ifBlank { cur.sceneCallbackNumber },
                            logs = (cur.logs + line).takeLast(MAX_LOGS),
                        )
                    } else {
                        val line = "[scene:${sender.take(8)}] ($kind) $body"
                        cur.copy(
                            sceneMessages = (cur.sceneMessages + SceneCallMsg(sender, kind, body)).takeLast(60),
                            logs = (cur.logs + line).takeLast(MAX_LOGS),
                        )
                    }
                }
                "UnitMemberAdded" -> {
                    val mk = obj.optString("member_device_key")
                    val role = obj.optString("role")
                    val line = "[unit] added ${mk.take(8)} ($role)"
                    cur.copy(
                        unitMembers = (cur.unitMembers + "$role:${mk.take(8)}").distinct().takeLast(8),
                        logs = (cur.logs + line).takeLast(MAX_LOGS),
                    )
                }
                "CloserStandby" -> {
                    val cid = obj.optString("case")
                    val pk = obj.optString("standby_pubkey")
                    val band = obj.optInt("eta_band", 0)
                    val confirmed = obj.optBoolean("confirmed", false)
                    cur.copy(
                        closerStandby = CloserStandbyOffer(cid, pk, band, confirmed),
                    )
                }
                "SeatOnScene" -> {
                    val seat = obj.optString("seat")
                    val cnt = obj.optInt("on_scene_count", cur.callerOnSceneCount + 1)
                    val line = "[scene] seat ${seat.take(8)} verified on scene ($cnt unit(s) on scene)"
                    cur.copy(
                        callerOnSceneCount = cnt,
                        logs = (cur.logs + line).takeLast(MAX_LOGS),
                    )
                }
                "SceneResolved" -> {
                    val resCase = obj.optString("case")
                    val atH = obj.optInt("at_height", 0)
                    val line = "[app] Case ${resCase.take(8)} resolved at block $atH — incident report window open"
                    val updatedBp = cur.ballotDue?.let { bp ->
                        if (bp.caseId == resCase) bp.copy(resolved = true) else bp
                    }
                    cur.copy(
                        ballotDue = updatedBp,
                        callerResolved = if (cur.callerActiveCase == resCase) true else cur.callerResolved,
                        logs = (cur.logs + line).takeLast(MAX_LOGS),
                    )
                }
                "AutoAcceptPolicy" -> {
                    val enabled = obj.optBoolean("enabled", false)
                    val maxM = obj.optLong("max_distance_m", 0L)
                    cur.copy(
                        nodeAutoAcceptEnabled = enabled,
                        nodeAutoAcceptMaxM = maxM,
                    )
                }
                "EvidenceUploadStatus" -> {
                    val up = obj.optInt("chunks_uploaded", 0)
                    val pend = obj.optInt("chunks_pending", 0)
                    val root = obj.optString("merkle_root", "")
                    cur.copy(
                        recording = cur.recording.copy(
                            chunksUploaded = up,
                            chunksPending = pend,
                            merkleRoot = root,
                        ),
                    )
                }
                "TwoFaSignRequired" -> {
                    val cid = obj.optString("case")
                    val kind = obj.optString("kind")
                    val scheme = obj.optString("scheme", "bip340").ifBlank { "bip340" }
                    val digestHex = obj.optString("digest_hex")
                    val displayText = obj.optString("display_text")
                    val credId = obj.optString("credential_id", "")
                    val rpId = obj.optString("rp_id", "bitaid").ifBlank { "bitaid" }
                    val reqJson = obj.optString("signer_request_json", "")
                    val line = "[app] 2FA required ($scheme $kind ${cid.take(8)}): $displayText"
                    cur.copy(
                        pendingTwoFa = TwoFaPrompt(
                            caseId = cid,
                            kind = kind,
                            scheme = scheme,
                            digestHex = digestHex,
                            displayText = displayText,
                            credentialId = credId,
                            rpId = rpId,
                            signerRequestJson = reqJson,
                        ),
                        logs = (cur.logs + line).takeLast(MAX_LOGS),
                    )
                }
                "PoolHealth" -> {
                    val raw = obj.optString("report_json", "")
                    val ph = if (raw.isNotBlank()) PoolHealthSnapshot.fromJson(raw) else PoolHealthSnapshot.emptyUnknown()
                    cur.copy(poolHealth = ph)
                }
                "RoleExited" -> {
                    val code = obj.optInt("code")
                    val line = "[app] role exited with code $code"
                    inCase = false
                    cur.copy(
                        alert = null,
                        pendingTwoFa = null,
                        location = null,
                        activeOffer = null,
                        ballotDue = null,
                        callerActiveCase = null,
                        callerResponders = 0,
                        callerOnSceneCount = 0,
                        onSceneRefusedNote = null,
                        seatPositions = emptyMap(),
                        callerResolved = false,
                        callerCancelling = false,
                        callerSending = false,
                        callerWaitingNote = "",
                        callerUpdates = emptyList(),
                        coordMessages = emptyList(),
                        sceneMessages = emptyList(),
                        sceneStills = emptyList(),
                        sceneVoices = emptyList(),
                        sceneCallbackNumber = null,
                        unitMembers = emptyList(),
                        closerStandby = null,
                        listeningHome = "",
                        listeningCells = 0,
                        nodeAutoAcceptEnabled = null,
                        nodeAutoAcceptMaxM = 0L,
                        poolHealth = PoolHealthSnapshot.emptyUnknown(),
                        logs = (cur.logs + line).takeLast(MAX_LOGS),
                    )
                }
                else -> cur
            }
        }
        return type
    }
}
