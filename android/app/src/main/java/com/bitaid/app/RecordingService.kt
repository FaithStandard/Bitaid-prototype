package com.bitaid.app

import android.Manifest
import android.annotation.SuppressLint
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.StatFs
import androidx.camera.core.CameraSelector
import androidx.camera.core.ConcurrentCamera
import androidx.camera.core.UseCaseGroup
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.video.FallbackStrategy
import androidx.camera.video.FileOutputOptions
import androidx.camera.video.Quality
import androidx.camera.video.QualitySelector
import androidx.camera.video.Recorder
import androidx.camera.video.Recording
import androidx.camera.video.VideoCapture
import androidx.camera.video.VideoRecordEvent
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.LifecycleService
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

data class RecordingFolderSummary(
    val name: String,
    val segmentCount: Int,
    val totalBytes: Long,
    val lastModifiedMs: Long,
)

/**
 * Isolated foreground LifecycleService for local caller emergency video+audio capture.
 * Runs separately from BitaidService so a camera/codec failure never brings down the node.
 *
 * - Attempts CameraX ConcurrentCamera (back + audio, front without audio); falls back cleanly
 *   to back camera + audio on devices without concurrent dual-camera support.
 * - 720p HD, ~2.5 Mbps, 60-second segments (`back_0001.mp4`, `front_0001.mp4`, ...).
 * - Writes per-segment SHA-256 + start/end timestamps to `manifest.json` in the same folder.
 * - Saves strictly locally under `getExternalFilesDir("recordings")/<case_id_or_ts>/` (zero upload).
 * - Stops cleanly if free storage falls below 500 MB.
 */
class RecordingService : LifecycleService() {

    private val mainHandler = Handler(Looper.getMainLooper())
    private val hashExecutor = Executors.newSingleThreadExecutor()
    private val manifestLock = Any()
    private val stopping = AtomicBoolean(false)
    /** Recordings started but not yet finalized; the session ends only once these reach 0. */
    private val openRecordings = AtomicInteger(0)

    private var wakeLock: PowerManager.WakeLock? = null
    private var cameraProvider: ProcessCameraProvider? = null
    private var backCapture: VideoCapture<Recorder>? = null
    private var frontCapture: VideoCapture<Recorder>? = null
    private var backRecording: Recording? = null
    private var frontRecording: Recording? = null

    private var sessionDir: File? = null
    private var folderName: String = ""
    private var modeLabel: String = ""
    private var hasMicPerm: Boolean = false
    private var segmentIndex: Int = 0
    private var completedSegments: Int = 0
    private var rotateRunnable: Runnable? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        super.onStartCommand(intent, flags, startId)
        when (intent?.action) {
            ACTION_STOP -> {
                stopSession(error = null)
                return START_NOT_STICKY
            }
            ACTION_START -> {
                if (BitaidState.snapshot.recording.active) {
                    return START_NOT_STICKY
                }
                val hint = intent.getStringExtra(EXTRA_CASE_HINT).orEmpty().trim()
                startSession(hint)
                return START_NOT_STICKY
            }
            else -> return START_NOT_STICKY
        }
    }

    private fun startSession(caseHint: String) {
        stopping.set(false)
        openRecordings.set(0)
        // start() only starts this service once the camera permission and free space checked out:
        // a service started with startForegroundService() that ends before startForeground() is a
        // crash, and this service shares the process with the node that carries the alert.
        val hasCam = ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
        hasMicPerm = ContextCompat.checkSelfPermission(this, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED
        val root = recordingsRoot(this)

        ensureChannel()
        val fgsType = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            if (hasMicPerm) {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA or ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE
            } else {
                ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA
            }
        } else {
            0
        }
        try {
            ServiceCompat.startForeground(this, NOTIF_ID, buildNotification(), fgsType)
        } catch (e: Exception) {
            val msg = "Not recording — foreground service refused (${e.message})"
            logRec(msg)
            BitaidState.update {
                it.copy(recording = RecordingState(active = false, error = msg))
            }
            stopSelf()
            return
        }

        if (!hasCam || freeSpaceMb(root) < MIN_FREE_MB) {
            stopSession(error = if (!hasCam) "Not recording — camera permission off" else "Not recording — low storage (<$MIN_FREE_MB MB)")
            return
        }

        acquireWakeLock()

        val ts = SimpleDateFormat("yyyyMMdd_HHmmss", Locale.US).format(Date())
        val safeHint = caseHint.replace(Regex("[^a-zA-Z0-9_-]"), "").take(16)
        folderName = if (safeHint.isNotEmpty()) "${safeHint}_$ts" else "case_$ts"
        val dir = File(root, folderName).apply { mkdirs() }
        sessionDir = dir
        segmentIndex = 0
        completedSegments = 0
        initManifest(dir, folderName)

        val providerFuture = ProcessCameraProvider.getInstance(this)
        providerFuture.addListener(
            {
                if (stopping.get()) return@addListener
                try {
                    val provider = providerFuture.get()
                    cameraProvider = provider
                    bindCamerasAndStart(provider)
                } catch (e: Exception) {
                    val msg = "Not recording — camera unavailable (${e.message})"
                    logRec(msg)
                    stopSession(error = msg)
                }
            },
            ContextCompat.getMainExecutor(this),
        )
    }

    private fun bindCamerasAndStart(provider: ProcessCameraProvider) {
        provider.unbindAll()

        val qualitySelector = QualitySelector.from(
            Quality.HD,
            FallbackStrategy.lowerQualityOrHigherThan(Quality.SD),
        )
        fun makeCapture(): VideoCapture<Recorder> {
            val rec = Recorder.Builder()
                .setQualitySelector(qualitySelector)
                .setTargetVideoEncodingBitRate(TARGET_BITRATE_BPS)
                .build()
            return VideoCapture.withOutput(rec)
        }

        // Look for a concurrent back + front camera pair.
        var backSelector: CameraSelector? = null
        var frontSelector: CameraSelector? = null
        for (group in provider.availableConcurrentCameraInfos) {
            val back = group.firstOrNull { it.lensFacing == CameraSelector.LENS_FACING_BACK }
            val front = group.firstOrNull { it.lensFacing == CameraSelector.LENS_FACING_FRONT }
            if (back != null && front != null) {
                backSelector = back.cameraSelector
                frontSelector = front.cameraSelector
                break
            }
        }

        var dualBound = false
        if (backSelector != null && frontSelector != null) {
            try {
                val bc = makeCapture()
                val fc = makeCapture()
                val backCfg = ConcurrentCamera.SingleCameraConfig(
                    backSelector,
                    UseCaseGroup.Builder().addUseCase(bc).build(),
                    this,
                )
                val frontCfg = ConcurrentCamera.SingleCameraConfig(
                    frontSelector,
                    UseCaseGroup.Builder().addUseCase(fc).build(),
                    this,
                )
                provider.bindToLifecycle(listOf(backCfg, frontCfg))
                backCapture = bc
                frontCapture = fc
                dualBound = true
            } catch (e: Exception) {
                logRec("Concurrent 2-camera bind failed (${e.message}); falling back to back camera")
                provider.unbindAll()
            }
        }

        if (!dualBound) {
            try {
                val bc = makeCapture()
                provider.bindToLifecycle(this, CameraSelector.DEFAULT_BACK_CAMERA, bc)
                backCapture = bc
                frontCapture = null
            } catch (e: Exception) {
                val msg = "Not recording — failed to open back camera (${e.message})"
                logRec(msg)
                stopSession(error = msg)
                return
            }
        }

        modeLabel = when {
            dualBound && hasMicPerm -> "2 cameras"
            dualBound -> "2 cameras (no audio)"
            hasMicPerm -> "back camera"
            else -> "back camera (no audio)"
        }
        logRec("started mode=$modeLabel folder=$folderName")
        BitaidState.update {
            it.copy(
                recording = RecordingState(
                    active = true,
                    modeLabel = modeLabel,
                    error = null,
                    folderName = folderName,
                    segmentsCompleted = 0,
                ),
            )
        }
        startNextSegment()
    }

    private fun startNextSegment() {
        if (stopping.get()) return
        val dir = sessionDir ?: return
        if (freeSpaceMb(dir) < MIN_FREE_MB) {
            val msg = "Stopped — low storage (<$MIN_FREE_MB MB)"
            logRec(msg)
            stopSession(error = msg)
            return
        }

        segmentIndex += 1
        val segNum = segmentIndex
        val startedMs = System.currentTimeMillis()
        val backVc = backCapture
        val frontVc = frontCapture

        if (backVc != null) {
            val outFile = File(dir, "back_%04d.mp4".format(Locale.US, segNum))
            backRecording = startOneCapture(backVc, outFile, "back", withAudio = hasMicPerm, startedMs = startedMs)
        }
        if (frontVc != null) {
            val outFile = File(dir, "front_%04d.mp4".format(Locale.US, segNum))
            frontRecording = startOneCapture(frontVc, outFile, "front", withAudio = false, startedMs = startedMs)
        }

        scheduleRotation()
    }

    @SuppressLint("MissingPermission")
    private fun startOneCapture(
        vc: VideoCapture<Recorder>,
        outFile: File,
        cameraTag: String,
        withAudio: Boolean,
        startedMs: Long,
    ): Recording? {
        return try {
            val pending = vc.output
                .prepareRecording(this, FileOutputOptions.Builder(outFile).build())
                .let { if (withAudio) it.withAudioEnabled() else it }
            val rec = pending.start(ContextCompat.getMainExecutor(this)) { event ->
                if (event is VideoRecordEvent.Finalize) {
                    openRecordings.decrementAndGet()
                    val finMs = System.currentTimeMillis()
                    if (event.hasError()) {
                        logRec("segment ${outFile.name} finalize error=${event.error}")
                    }
                    if (outFile.exists() && outFile.length() > 0L) {
                        val dir = sessionDir
                        runCatching { hashExecutor.execute {
                            val digest = sha256Hex(outFile)
                            if (dir != null) {
                                appendManifestEntry(
                                    dir = dir,
                                    fileName = outFile.name,
                                    camera = cameraTag,
                                    startedMs = startedMs,
                                    finalizedMs = finMs,
                                    bytes = outFile.length(),
                                    sha256 = digest,
                                )
                            }
                            completedSegments += 1
                            BitaidState.update { cur ->
                                cur.copy(
                                    recording = cur.recording.copy(segmentsCompleted = completedSegments),
                                )
                            }
                        } }.onFailure { logRec("could not hash ${outFile.name}: ${it.message}") }
                    }
                }
            }
            openRecordings.incrementAndGet()
            rec
        } catch (e: Exception) {
            logRec("startOneCapture($cameraTag) failed: ${e.message}")
            null
        }
    }

    private fun scheduleRotation() {
        rotateRunnable?.let { mainHandler.removeCallbacks(it) }
        val r = Runnable {
            if (stopping.get()) return@Runnable
            backRecording?.stop()
            backRecording = null
            frontRecording?.stop()
            frontRecording = null
            // Brief 250 ms gap lets MediaMuxer finalize cleanly before opening the next segment.
            mainHandler.postDelayed(
                {
                    if (!stopping.get()) {
                        startNextSegment()
                    }
                },
                250L,
            )
        }
        rotateRunnable = r
        mainHandler.postDelayed(r, SEGMENT_DURATION_MS)
    }

    private fun stopSession(error: String?) {
        if (!stopping.compareAndSet(false, true)) return
        rotateRunnable?.let { mainHandler.removeCallbacks(it) }
        rotateRunnable = null
        runCatching { backRecording?.stop() }
        backRecording = null
        runCatching { frontRecording?.stop() }
        frontRecording = null
        finishWhenFinalized(error, System.currentTimeMillis())
    }

    /** Waits (max 5 s) for the stopped segments to finalize, so the last clip is closed and hashed
     *  before the camera is released and the service ends. */
    private fun finishWhenFinalized(error: String?, since: Long) {
        if (openRecordings.get() > 0 && System.currentTimeMillis() - since < FINALIZE_WAIT_MS) {
            mainHandler.postDelayed({ finishWhenFinalized(error, since) }, 100L)
            return
        }
        runCatching { cameraProvider?.unbindAll() }
        backCapture = null
        frontCapture = null
        BitaidState.update {
            it.copy(
                recording = RecordingState(
                    active = false,
                    modeLabel = "",
                    error = error,
                    folderName = folderName,
                    segmentsCompleted = completedSegments,
                ),
            )
        }
        logRec(if (error != null) "stopped ($error)" else "stopped cleanly ($completedSegments segments)")
        releaseWakeLock()
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        if (!stopping.get()) {
            // ended by the system: release what we can now, no waiting
            stopping.set(true)
            rotateRunnable?.let { mainHandler.removeCallbacks(it) }
            runCatching { backRecording?.stop() }
            runCatching { frontRecording?.stop() }
            runCatching { cameraProvider?.unbindAll() }
            releaseWakeLock()
        }
        hashExecutor.shutdown() // queued hashes still run to completion
        super.onDestroy()
    }

    private fun initManifest(dir: File, name: String) {
        synchronized(manifestLock) {
            val f = File(dir, "manifest.json")
            if (!f.exists()) {
                val root = JSONObject()
                    .put("folder", name)
                    .put("created_at_ms", System.currentTimeMillis())
                    .put("segments", JSONArray())
                runCatching { f.writeText(root.toString(2)) }
            }
        }
    }

    private fun appendManifestEntry(
        dir: File,
        fileName: String,
        camera: String,
        startedMs: Long,
        finalizedMs: Long,
        bytes: Long,
        sha256: String,
    ) {
        synchronized(manifestLock) {
            val f = File(dir, "manifest.json")
            val root = runCatching { JSONObject(f.readText()) }.getOrElse {
                JSONObject()
                    .put("folder", dir.name)
                    .put("created_at_ms", startedMs)
                    .put("segments", JSONArray())
            }
            val arr = root.optJSONArray("segments") ?: JSONArray().also { root.put("segments", it) }
            arr.put(
                JSONObject()
                    .put("file", fileName)
                    .put("camera", camera)
                    .put("started_at_ms", startedMs)
                    .put("finalized_at_ms", finalizedMs)
                    .put("bytes", bytes)
                    .put("sha256", sha256),
            )
            runCatching { f.writeText(root.toString(2)) }
        }
    }

    private fun sha256Hex(file: File): String {
        return try {
            val md = MessageDigest.getInstance("SHA-256")
            val buf = ByteArray(64 * 1024)
            FileInputStream(file).use { fis ->
                while (true) {
                    val n = fis.read(buf)
                    if (n <= 0) break
                    md.update(buf, 0, n)
                }
            }
            md.digest().joinToString("") { "%02x".format(it) }
        } catch (_: Exception) {
            ""
        }
    }

    private fun freeSpaceMb(dir: File): Long {
        return try {
            val target = if (dir.exists()) dir else filesDir
            val stat = StatFs(target.absolutePath)
            (stat.availableBlocksLong * stat.blockSizeLong) / (1024L * 1024L)
        } catch (_: Exception) {
            Long.MAX_VALUE
        }
    }

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            val ch = NotificationChannel(
                CHANNEL_ID,
                "Bitaid background",
                NotificationManager.IMPORTANCE_LOW,
            )
            nm.createNotificationChannel(ch)
        }
    }

    // Neutral on purpose: the notification shows in the status bar, also while the duress decoy
    // screen claims the alert was cancelled. The in-app indicator tells the caller it records.
    private fun buildNotification(): Notification {
        val openIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("Bitaid")
            .setContentText("Running")
            .setOngoing(true)
            .setContentIntent(openIntent)
            .build()
    }

    private fun acquireWakeLock() {
        if (wakeLock == null) {
            val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
            wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "Bitaid::RecordingWakeLock").apply {
                setReferenceCounted(false)
                acquire(2 * 60 * 60 * 1000L) // 2 h safety cap
            }
        }
    }

    private fun releaseWakeLock() {
        wakeLock?.let { wl ->
            if (wl.isHeld) runCatching { wl.release() }
        }
        wakeLock = null
    }

    private fun logRec(msg: String) {
        BitaidState.update { cur ->
            cur.copy(logs = (cur.logs + "[rec] $msg").takeLast(200))
        }
    }

    companion object {
        const val ACTION_START = "com.bitaid.app.REC_START"
        const val ACTION_STOP = "com.bitaid.app.REC_STOP"
        const val EXTRA_CASE_HINT = "case_hint"

        private const val CHANNEL_ID = "bitaid_recording"
        private const val NOTIF_ID = 4202
        private const val SEGMENT_DURATION_MS = 60_000L
        private const val TARGET_BITRATE_BPS = 2_500_000
        private const val MIN_FREE_MB = 500L
        private const val FINALIZE_WAIT_MS = 5_000L

        fun start(context: Context, caseHint: String = "") {
            val hasCam = ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED
            val lowSpace = runCatching {
                val st = StatFs(recordingsRoot(context).apply { mkdirs() }.absolutePath)
                st.availableBlocksLong * st.blockSizeLong / (1024L * 1024L) < MIN_FREE_MB
            }.getOrDefault(false)
            if (!hasCam || lowSpace) {
                val msg = if (!hasCam) "Not recording — camera permission off" else "Not recording — low storage (<$MIN_FREE_MB MB)"
                BitaidState.update { cur ->
                    cur.copy(
                        recording = RecordingState(active = false, error = msg),
                        logs = (cur.logs + "[rec] $msg").takeLast(200),
                    )
                }
                return
            }
            val intent = Intent(context, RecordingService::class.java).apply {
                action = ACTION_START
                putExtra(EXTRA_CASE_HINT, caseHint)
            }
            ContextCompat.startForegroundService(context, intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, RecordingService::class.java).apply {
                action = ACTION_STOP
            }
            runCatching { context.startService(intent) }
        }

        fun recordingsRoot(context: Context): File {
            return context.getExternalFilesDir("recordings")
                ?: File(context.filesDir, "recordings")
        }

        fun listFolders(context: Context): List<RecordingFolderSummary> {
            val root = recordingsRoot(context)
            val dirs = root.listFiles()?.filter { it.isDirectory } ?: return emptyList()
            return dirs.map { dir ->
                val files = dir.listFiles().orEmpty()
                val segs = files.count { it.name.endsWith(".mp4", ignoreCase = true) }
                val bytes = files.sumOf { it.length() }
                RecordingFolderSummary(
                    name = dir.name,
                    segmentCount = segs,
                    totalBytes = bytes,
                    lastModifiedMs = dir.lastModified(),
                )
            }.sortedByDescending { it.lastModifiedMs }
        }

        fun deleteFolder(context: Context, folderName: String): Boolean {
            val root = recordingsRoot(context)
            val target = File(root, folderName)
            if (!target.exists() || target.parentFile?.canonicalPath != root.canonicalPath) {
                return false
            }
            return target.deleteRecursively()
        }
    }
}
