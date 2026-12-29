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
import android.graphics.Bitmap
import android.graphics.Matrix
import android.media.MediaCodec
import android.media.MediaMetadataRetriever
import android.media.MediaRecorder
import android.util.Size
import android.view.Surface
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.StatFs
import android.os.SystemClock
import android.util.Base64
import androidx.camera.core.CameraSelector
import androidx.camera.core.ConcurrentCamera
import androidx.camera.core.ImageCapture
import androidx.camera.core.ImageCaptureException
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.core.UseCaseGroup
import androidx.camera.core.resolutionselector.ResolutionSelector
import androidx.camera.core.resolutionselector.ResolutionStrategy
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
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.math.abs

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
 * - 480p SD, ~500 kbps (Tor-safe live BCAEN streaming: ~3.75 MB / 15 chunks per 60 s segment),
 *   60-second segments (`back_0001.mp4`, `front_0001.mp4`, ...).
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
    private var backPreview: Preview? = null
    private var backRecorder: MediaRecorder? = null
    private var backInputSurface: Surface? = null
    private var activeBackFile: File? = null
    private var activeBackStartMs: Long = 0L
    private var activeBackAutoRollover: Boolean = false
    private var queuedBackFile: File? = null
    private var queuedBackAutoRollover: Boolean = false
    private var nextSegmentQueued: Boolean = false
    private var useSeamlessBack: Boolean = false
    private var seamlessWatch: Runnable? = null
    /** Where the last seamless file ended (used on [hashExecutor] only). */
    private var seamlessEndMs: Long = 0L
    private var imageCapture: ImageCapture? = null
    private var backRecording: Recording? = null
    private var frontRecording: Recording? = null

    private var sessionDir: File? = null
    private var folderName: String = ""
    private var sessionStreamId: String = ""
    private var modeLabel: String = ""
    private var hasMicPerm: Boolean = false
    private var segmentIndex: Int = 0
    private var completedSegments: Int = 0
    private var stillIndex: Int = 0
    private var autoStillsSent: Int = 0
    private var lastStillMs: Long = 0L
    private var rotateRunnable: Runnable? = null
    private var stillRunnable: Runnable? = null
    private var isDualCamera: Boolean = false
    private var frontStillDisabled: Boolean = false

    /** A test recording (Settings): the same recorder, with no alert and nothing sent. */
    private var testMode: Boolean = false
    /** The case of an alert raised while a test recording was closing: its recording starts right after. */
    private var alertWaiting: String? = null

    /** One finished back-camera clip, by the clock ([startedMs]..[finMs]) and by its own length. */
    private class ClipTime(val startedMs: Long, val finMs: Long, val durMs: Long?, val seamless: Boolean)

    /** (used on [hashExecutor] only) */
    private val clipTimes = mutableListOf<ClipTime>()

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        super.onStartCommand(intent, flags, startId)
        when (intent?.action) {
            ACTION_STOP -> {
                stopSession(error = null)
                return START_NOT_STICKY
            }
            ACTION_SNAP_STILL -> {
                if (BitaidState.snapshot.recording.active && !stopping.get()) {
                    val lens = intent.getStringExtra(EXTRA_CAMERA_LENS).orEmpty().ifBlank { "back" }
                    captureAndSendStill(manual = true, requestedLens = lens)
                }
                return START_NOT_STICKY
            }
            ACTION_START -> {
                val test = intent.getBooleanExtra(EXTRA_TEST, false)
                val hint = intent.getStringExtra(EXTRA_CASE_HINT).orEmpty().trim()
                if (testMode && !test) {
                    // a real alert during a test recording takes it over, without closing the camera
                    if (stopping.get()) {
                        alertWaiting = hint
                    } else {
                        testMode = false
                        logRec("an alert was raised during a test recording; it goes on as the alert's")
                        BitaidState.update { it.copy(recording = it.recording.copy(test = false)) }
                    }
                    return START_NOT_STICKY
                }
                if (BitaidState.snapshot.recording.active || testMode) {
                    return START_NOT_STICKY
                }
                testMode = test
                startSession(if (test) TEST_PREFIX else hint)
                return START_NOT_STICKY
            }
            else -> return START_NOT_STICKY
        }
    }

    private fun startSession(caseHint: String) {
        stopping.set(false)
        openRecordings.set(0)
        hashExecutor.execute { clipTimes.clear() }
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
        sessionStreamId = folderName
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
                    stillIndex = 0
                    autoStillsSent = 0
                    lastStillMs = 0L
                    frontStillDisabled = false
                    captureStartupStillsThenRecord(provider)
                } catch (e: Exception) {
                    val msg = "Not recording — camera unavailable (${e.message})"
                    logRec(msg)
                    stopSession(error = msg)
                }
            },
            ContextCompat.getMainExecutor(this),
        )
    }

    // ~1 MP is plenty for a 640 px still; full sensor resolution (12+ MP) decodes to a 48+ MB bitmap,
    // doubled by the rotation copy: an OutOfMemoryError here would end the node's process too.
    private fun makeStillImageCapture(): ImageCapture = ImageCapture.Builder()
        .setCaptureMode(ImageCapture.CAPTURE_MODE_MINIMIZE_LATENCY)
        .setResolutionSelector(
            ResolutionSelector.Builder()
                .setResolutionStrategy(
                    ResolutionStrategy(Size(1280, 960), ResolutionStrategy.FALLBACK_RULE_CLOSEST_LOWER_THEN_HIGHER),
                )
                .build(),
        )
        .build()

    private fun makeVideoCapture(): VideoCapture<Recorder> {
        val qualitySelector = QualitySelector.from(
            Quality.LOWEST,
            FallbackStrategy.higherQualityOrLowerThan(Quality.SD),
        )
        val rec = Recorder.Builder()
            .setQualitySelector(qualitySelector)
            .setTargetVideoEncodingBitRate(TARGET_BITRATE_BPS)
            .build()
        return VideoCapture.withOutput(rec)
    }

    /**
     * Captures a single quick still from [selector] with a hard 2.5 s safety timeout so a slow
     * or broken HAL can never stall video recording. Runs [onDone] strictly once on mainHandler.
     */
    private fun snapOneQuickStill(
        provider: ProcessCameraProvider,
        selector: CameraSelector,
        cameraTag: String,
        delaySendMs: Long,
        onDone: (Boolean) -> Unit,
    ) {
        val dir = sessionDir
        if (stopping.get() || dir == null || hashExecutor.isShutdown) {
            onDone(false)
            return
        }
        val ic = try {
            provider.unbindAll()
            val c = makeStillImageCapture()
            provider.bindToLifecycle(this, selector, c)
            c
        } catch (e: Exception) {
            if (cameraTag == "front" && !frontStillDisabled) {
                frontStillDisabled = true
                logRec("front camera unavailable (${e.message}); staying on back-only stills")
            } else {
                logRec("quick $cameraTag bind failed: ${e.message}")
            }
            onDone(false)
            return
        }
        val finished = AtomicBoolean(false)
        val timeout = Runnable {
            if (finished.compareAndSet(false, true)) {
                logRec("quick $cameraTag still timed out")
                onDone(false)
            }
        }
        mainHandler.postDelayed(timeout, QUICK_STILL_TIMEOUT_MS)
        val nowMs = System.currentTimeMillis()
        runCatching {
            ic.takePicture(
                hashExecutor,
                object : ImageCapture.OnImageCapturedCallback() {
                    override fun onCaptureSuccess(image: ImageProxy) {
                        try {
                            val rot = image.imageInfo.rotationDegrees
                            val rawBmp = image.toBitmap()
                            val bmp = if (rot != 0) {
                                val m = Matrix().apply { postRotate(rot.toFloat()) }
                                Bitmap.createBitmap(rawBmp, 0, 0, rawBmp.width, rawBmp.height, m, true).also {
                                    if (it !== rawBmp) rawBmp.recycle()
                                }
                            } else {
                                rawBmp
                            }
                            processAndDispatchStill(dir, bmp, cameraTag, nowMs, delaySendMs)
                        } catch (e: Throwable) {
                            logRec("quick $cameraTag still process failed: ${e.javaClass.simpleName} ${e.message}")
                        } finally {
                            image.close()
                            if (finished.compareAndSet(false, true)) {
                                mainHandler.removeCallbacks(timeout)
                                mainHandler.post { onDone(true) }
                            }
                        }
                    }

                    override fun onError(exception: ImageCaptureException) {
                        logRec("quick $cameraTag still capture failed: ${exception.message}")
                        if (finished.compareAndSet(false, true)) {
                            mainHandler.removeCallbacks(timeout)
                            mainHandler.post { onDone(false) }
                        }
                    }
                },
            )
        }.onFailure {
            if (finished.compareAndSet(false, true)) {
                mainHandler.removeCallbacks(timeout)
                logRec("quick $cameraTag takePicture failed: ${it.message}")
                onDone(false)
            }
        }
    }

    /**
     * At alert press (before video starts), snap a front still (caller's face) and a back still
     * (the scene), then bind video cameras and start recording. Replaces the +5 s first auto-still.
     */
    private fun captureStartupStillsThenRecord(provider: ProcessCameraProvider) {
        val startMs = SystemClock.elapsedRealtime()
        snapOneQuickStill(provider, CameraSelector.DEFAULT_FRONT_CAMERA, "front", delaySendMs = 0L) { frontOk ->
            if (stopping.get()) return@snapOneQuickStill
            val backDelay = if (frontOk) 16_000L else 0L
            snapOneQuickStill(provider, CameraSelector.DEFAULT_BACK_CAMERA, "back", delaySendMs = backDelay) { backOk ->
                if (stopping.get()) return@snapOneQuickStill
                val elapsed = SystemClock.elapsedRealtime() - startMs
                val sent = (if (frontOk) 1 else 0) + (if (backOk) 1 else 0)
                autoStillsSent = sent
                if (sent > 0) lastStillMs = System.currentTimeMillis()
                logRec("startup stills done in ${elapsed} ms (front=$frontOk, back=$backOk)")
                bindCamerasAndStart(provider)
            }
        }
    }

    private fun rebindBackVideo(provider: ProcessCameraProvider): Boolean {
        provider.unbindAll()
        for (withStill in listOf(true, false)) {
            try {
                val bc = makeVideoCapture()
                val ic = if (withStill) makeStillImageCapture() else null
                if (ic != null) {
                    provider.bindToLifecycle(this, CameraSelector.DEFAULT_BACK_CAMERA, bc, ic)
                } else {
                    provider.bindToLifecycle(this, CameraSelector.DEFAULT_BACK_CAMERA, bc)
                }
                backCapture = bc
                frontCapture = null
                imageCapture = ic
                return true
            } catch (_: Exception) {
                provider.unbindAll()
            }
        }
        return false
    }

    private fun bindCamerasAndStart(provider: ProcessCameraProvider) {
        provider.unbindAll()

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
        imageCapture = null

        if (backSelector != null && frontSelector != null) {
            // Try concurrent back (video + still) + front (video); fall back to video-only concurrent if HAL limits surfaces.
            for (withStill in listOf(true, false)) {
                try {
                    val bc = makeVideoCapture()
                    val fc = makeVideoCapture()
                    val ic = if (withStill) makeStillImageCapture() else null
                    val backGroup = UseCaseGroup.Builder().addUseCase(bc).apply {
                        if (ic != null) addUseCase(ic)
                    }.build()
                    val backCfg = ConcurrentCamera.SingleCameraConfig(backSelector, backGroup, this)
                    val frontCfg = ConcurrentCamera.SingleCameraConfig(
                        frontSelector,
                        UseCaseGroup.Builder().addUseCase(fc).build(),
                        this,
                    )
                    provider.bindToLifecycle(listOf(backCfg, frontCfg))
                    backCapture = bc
                    frontCapture = fc
                    imageCapture = ic
                    dualBound = true
                    break
                } catch (e: Exception) {
                    if (withStill) {
                        logRec("Concurrent bind with ImageCapture failed (${e.message}); retrying video-only")
                    } else {
                        logRec("Concurrent 2-camera bind failed (${e.message}); falling back to back camera")
                    }
                    provider.unbindAll()
                }
            }
        }

        if (!dualBound) {
            if (!tryBindSeamlessBack(provider) && !rebindBackVideo(provider)) {
                val msg = "Not recording — failed to open back camera"
                logRec(msg)
                stopSession(error = msg)
                return
            }
        }

        isDualCamera = dualBound
        modeLabel = when {
            dualBound && hasMicPerm -> "2 cameras"
            dualBound -> "2 cameras (no audio)"
            useSeamlessBack && hasMicPerm -> "back camera (seamless)"
            useSeamlessBack -> "back camera (seamless, no audio)"
            hasMicPerm -> "back camera"
            else -> "back camera (no audio)"
        }
        logRec("started mode=$modeLabel folder=$folderName stillCapture=${imageCapture != null}")
        BitaidState.update {
            it.copy(
                recording = RecordingState(
                    active = true,
                    modeLabel = modeLabel,
                    error = null,
                    folderName = folderName,
                    segmentsCompleted = 0,
                    test = testMode,
                    startedAtMs = System.currentTimeMillis(),
                ),
            )
        }
        if (!useSeamlessBack) {
            startNextSegment(autoRollover = false)
        }
        scheduleAutoStills()
    }

    /**
     * Zero-pause back-camera rollover via `MediaCodec.createPersistentInputSurface()` +
     * `MediaRecorder.setNextOutputFile(File)` (API 26+). Android changes files only when the current one
     * reaches its maximum size, never on a duration limit, so the files are cut by size. Falls back to CameraX
     * `VideoCapture<Recorder>` if the device rejects the surface, writes nothing, or lets a file run too long
     * ([watchSeamless]).
     */
    @SuppressLint("MissingPermission")
    private fun tryBindSeamlessBack(provider: ProcessCameraProvider): Boolean {
        val dir = sessionDir ?: return false
        for (withStill in listOf(true, false)) {
            try {
                val preview = Preview.Builder()
                    .setResolutionSelector(
                        ResolutionSelector.Builder()
                            .setResolutionStrategy(
                                ResolutionStrategy(
                                    Size(640, 480),
                                    ResolutionStrategy.FALLBACK_RULE_CLOSEST_LOWER_THEN_HIGHER,
                                ),
                            )
                            .build(),
                    )
                    .build()
                val ic = if (withStill) makeStillImageCapture() else null
                useSeamlessBack = true
                val boundCamera = if (ic != null) {
                    provider.bindToLifecycle(this, CameraSelector.DEFAULT_BACK_CAMERA, preview, ic)
                } else {
                    provider.bindToLifecycle(this, CameraSelector.DEFAULT_BACK_CAMERA, preview)
                }
                val rawRot = boundCamera.cameraInfo.sensorRotationDegrees
                val rotation = if (rawRot in setOf(0, 90, 180, 270)) rawRot else 0
                preview.setSurfaceProvider(ContextCompat.getMainExecutor(this)) { request ->
                    if (stopping.get() || !useSeamlessBack) {
                        request.willNotProvideSurface()
                        return@setSurfaceProvider
                    }
                    var surface: Surface? = null
                    var recorder: MediaRecorder? = null
                    try {
                        val size = request.resolution
                        segmentIndex += 1
                        val firstFile = File(dir, "back_%04d.mp4".format(Locale.US, segmentIndex))
                        val startedMs = System.currentTimeMillis()
                        val inputSurface = MediaCodec.createPersistentInputSurface()
                        surface = inputSurface
                        val mr = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                            MediaRecorder(this)
                        } else {
                            @Suppress("DEPRECATION")
                            MediaRecorder()
                        }
                        recorder = mr
                        mr.apply {
                            if (hasMicPerm) setAudioSource(MediaRecorder.AudioSource.MIC)
                            setVideoSource(MediaRecorder.VideoSource.SURFACE)
                            setOutputFormat(MediaRecorder.OutputFormat.MPEG_4)
                            setVideoEncoder(MediaRecorder.VideoEncoder.H264)
                            if (hasMicPerm) {
                                setAudioEncoder(MediaRecorder.AudioEncoder.AAC)
                                setAudioEncodingBitRate(SEAMLESS_AUDIO_BPS)
                                setAudioSamplingRate(44_100)
                            }
                            setVideoEncodingBitRate(TARGET_BITRATE_BPS)
                            setVideoFrameRate(30)
                            setVideoSize(size.width, size.height)
                            setOrientationHint(rotation)
                            setMaxFileSize(SEAMLESS_FILE_BYTES)
                            setInputSurface(inputSurface)
                            setOutputFile(firstFile)
                            setOnInfoListener { _, what, _ -> handleSeamlessInfo(what) }
                            setOnErrorListener { _, what, extra ->
                                logRec("seamless MediaRecorder error what=$what extra=$extra; falling back")
                                fallbackFromSeamless("MediaRecorder error $what/$extra")
                            }
                            prepare()
                            start()
                        }
                        backInputSurface = inputSurface
                        backRecorder = mr
                        activeBackFile = firstFile
                        activeBackStartMs = startedMs
                        activeBackAutoRollover = false
                        queuedBackFile = null
                        queuedBackAutoRollover = false
                        nextSegmentQueued = false
                        request.provideSurface(inputSurface, ContextCompat.getMainExecutor(this)) { }
                        queueNextSeamlessFile()
                        watchSeamless()
                    } catch (e: Exception) {
                        logRec("seamless MediaRecorder start failed (${e.message}); falling back")
                        runCatching { recorder?.release() }
                        runCatching { surface?.release() }
                        runCatching { request.willNotProvideSurface() }
                        fallbackFromSeamless("start failed: ${e.message}")
                    }
                }
                // (also for a phone that never asks for the surface)
                watchSeamless()
                backPreview = preview
                backCapture = null
                frontCapture = null
                imageCapture = ic
                return true
            } catch (e: Exception) {
                useSeamlessBack = false
                if (withStill) {
                    logRec("seamless bind with ImageCapture failed (${e.message}); retrying video-only")
                } else {
                    logRec("seamless MediaRecorder bind failed (${e.message}); falling back to VideoCapture")
                }
                provider.unbindAll()
            }
        }
        return false
    }

    /** After [SEAMLESS_FIRST_CHECK_MS], then every [SEAMLESS_CHECK_MS]: the current file must have grown, and
     *  be no older than [SEAMLESS_MAX_AGE_MS]. A phone that writes nothing, or a scene so still that its file never fills up,
     *  goes on with the ordinary recorder: a short pause costs less than footage lost with the phone. */
    private fun watchSeamless() {
        seamlessWatch?.let { mainHandler.removeCallbacks(it) }
        var lastFile: File? = activeBackFile
        var lastSize = 0L
        val r = object : Runnable {
            override fun run() {
                if (stopping.get() || !useSeamlessBack) return
                val f = activeBackFile
                val size = f?.length() ?: 0L
                when {
                    f == lastFile && size <= lastSize -> fallbackFromSeamless("nothing written since the last check")
                    System.currentTimeMillis() - activeBackStartMs > SEAMLESS_MAX_AGE_MS ->
                        fallbackFromSeamless("the file is over ${SEAMLESS_MAX_AGE_MS / 1000} s old")
                    else -> {
                        lastFile = f
                        lastSize = size
                        mainHandler.postDelayed(this, SEAMLESS_CHECK_MS)
                    }
                }
            }
        }
        seamlessWatch = r
        mainHandler.postDelayed(r, SEAMLESS_FIRST_CHECK_MS)
    }

    private fun queueNextSeamlessFile() {
        val dir = sessionDir ?: return
        val recorder = backRecorder ?: return
        if (stopping.get() || nextSegmentQueued) return
        if (freeSpaceMb(dir) < MIN_FREE_MB) {
            val msg = "Stopped — low storage (<$MIN_FREE_MB MB)"
            logRec(msg)
            stopSession(error = msg)
            return
        }
        segmentIndex += 1
        val nextFile = File(dir, "back_%04d.mp4".format(Locale.US, segmentIndex))
        try {
            recorder.setNextOutputFile(nextFile)
            queuedBackFile = nextFile
            queuedBackAutoRollover = true
            nextSegmentQueued = true
        } catch (e: Exception) {
            logRec("setNextOutputFile failed (${e.message}); falling back at segment boundary")
            queuedBackFile = null
            queuedBackAutoRollover = false
            nextSegmentQueued = false
        }
    }

    private fun handleSeamlessInfo(what: Int) {
        if (stopping.get()) return
        when (what) {
            MediaRecorder.MEDIA_RECORDER_INFO_NEXT_OUTPUT_FILE_STARTED -> {
                val nowMs = System.currentTimeMillis()
                val finished = activeBackFile
                val finishedStart = activeBackStartMs
                val finishedAuto = activeBackAutoRollover
                activeBackFile = queuedBackFile
                activeBackStartMs = nowMs
                activeBackAutoRollover = queuedBackAutoRollover
                queuedBackFile = null
                queuedBackAutoRollover = false
                nextSegmentQueued = false
                if (finished != null) {
                    finalizeSegmentFile(
                        outFile = finished,
                        cameraTag = "back",
                        startedMs = finishedStart,
                        finMs = nowMs,
                        containerDurationMs = null,
                        autoRollover = finishedAuto,
                        seamless = true,
                    )
                }
                queueNextSeamlessFile()
            }
            MediaRecorder.MEDIA_RECORDER_INFO_MAX_FILESIZE_APPROACHING -> {
                if (!nextSegmentQueued) {
                    queueNextSeamlessFile()
                }
            }
            MediaRecorder.MEDIA_RECORDER_INFO_MAX_FILESIZE_REACHED -> {
                logRec("seamless rollover did not start next file; falling back to VideoCapture")
                fallbackFromSeamless("file full and no next one")
            }
        }
    }

    /** Returns whether it leaves footage behind, so that what follows continues a recording. */
    private fun stopSeamlessRecorder(finalizeCurrent: Boolean): Boolean {
        seamlessWatch?.let { mainHandler.removeCallbacks(it) }
        seamlessWatch = null
        val nowMs = System.currentTimeMillis()
        val recorder = backRecorder
        backRecorder = null
        val surface = backInputSurface
        backInputSurface = null
        val finished = activeBackFile
        val finishedStart = activeBackStartMs
        val finishedAuto = activeBackAutoRollover
        val queued = queuedBackFile
        activeBackFile = null
        queuedBackFile = null
        queuedBackAutoRollover = false
        nextSegmentQueued = false
        backPreview = null
        if (recorder != null) {
            runCatching { recorder.stop() }
            runCatching { recorder.release() }
        }
        if (surface != null) {
            runCatching { surface.release() }
        }
        // The next file exists from the moment it is queued. It is empty, unless Android had just changed to it
        // and its notice was still on the way: then it holds the last moments.
        val tailMs = queued?.takeIf { it.length() > 0L }?.let { mp4DurationMs(it) }
        if (queued != null && queued.length() == 0L) runCatching { queued.delete() }
        if (finalizeCurrent && finished != null) {
            finalizeSegmentFile(
                outFile = finished,
                cameraTag = "back",
                startedMs = finishedStart,
                finMs = nowMs - (tailMs ?: 0L),
                containerDurationMs = null,
                autoRollover = finishedAuto,
                seamless = true,
            )
            if (queued != null && tailMs != null) {
                finalizeSegmentFile(
                    outFile = queued,
                    cameraTag = "back",
                    startedMs = nowMs - tailMs,
                    finMs = nowMs,
                    containerDurationMs = tailMs,
                    autoRollover = true,
                    seamless = true,
                )
            }
        }
        // (a file Android changed to follows one already filed, even if nothing reached it yet)
        return finishedAuto || (finished != null && finished.length() > 0L)
    }

    /** The app itself changes recorders here: with footage already on file, the recording goes on after a short
     *  pause, and says so. */
    private fun fallbackFromSeamless(reason: String) {
        if (!useSeamlessBack || stopping.get()) return
        logRec("seamless recording ends: $reason")
        useSeamlessBack = false
        val goesOn = stopSeamlessRecorder(finalizeCurrent = true)
        val provider = cameraProvider ?: return
        if (!rebindBackVideo(provider)) {
            val msg = "Stopped — failed to fall back after $reason"
            logRec(msg)
            stopSession(error = msg)
            return
        }
        modeLabel = if (hasMicPerm) "back camera" else "back camera (no audio)"
        BitaidState.update { it.copy(recording = it.recording.copy(modeLabel = modeLabel)) }
        startNextSegment(autoRollover = goesOn)
    }

    private fun startNextSegment(autoRollover: Boolean) {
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
            backRecording = startOneCapture(
                backVc,
                outFile,
                "back",
                withAudio = hasMicPerm,
                startedMs = startedMs,
                autoRollover = autoRollover,
            )
        }
        if (frontVc != null) {
            val outFile = File(dir, "front_%04d.mp4".format(Locale.US, segNum))
            frontRecording = startOneCapture(
                frontVc,
                outFile,
                "front",
                withAudio = false,
                startedMs = startedMs,
                autoRollover = autoRollover,
            )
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
        autoRollover: Boolean,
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
                    val recNanos = event.recordingStats.recordedDurationNanos
                    val containerMs = if (recNanos > 0L) recNanos / 1_000_000L else null
                    finalizeSegmentFile(
                        outFile = outFile,
                        cameraTag = cameraTag,
                        startedMs = startedMs,
                        finMs = finMs,
                        containerDurationMs = containerMs,
                        autoRollover = autoRollover,
                        seamless = false,
                    )
                }
            }
            openRecordings.incrementAndGet()
            rec
        } catch (e: Exception) {
            logRec("startOneCapture($cameraTag) failed: ${e.message}")
            null
        }
    }

    private fun mp4DurationMs(file: File): Long? {
        val mmr = MediaMetadataRetriever()
        return try {
            mmr.setDataSource(file.absolutePath)
            val ms = mmr.extractMetadata(MediaMetadataRetriever.METADATA_KEY_DURATION)?.toLongOrNull()
                ?: return null
            if (ms <= 0L) null else ms
        } catch (_: Throwable) {
            null
        } finally {
            runCatching { mmr.release() }
        }
    }

    private fun finalizeSegmentFile(
        outFile: File,
        cameraTag: String,
        startedMs: Long,
        finMs: Long,
        containerDurationMs: Long?,
        autoRollover: Boolean,
        seamless: Boolean,
    ) {
        if (!outFile.exists() || outFile.length() <= 0L) return
        val dir = sessionDir
        val streamId = sessionStreamId
        runCatching {
            hashExecutor.execute {
                val digest = sha256Hex(outFile)
                val durMs = containerDurationMs ?: mp4DurationMs(outFile)
                if (cameraTag == "back") clipTimes += ClipTime(startedMs, finMs, durMs, seamless)
                // A seamless recording goes by the clock at each change of file, where one ends and the next
                // starts: no second is lost between them, and small differences with the video's own length
                // never add up. Its first file counts back from its end, since the camera takes a while to open.
                // If the video is much shorter or longer than that, the clock does not describe it: its own
                // length does, and the next file starts by the clock again.
                val fromMs = when {
                    seamless && autoRollover && abs(startedMs - seamlessEndMs) <= SEAMLESS_SKEW_MS -> seamlessEndMs
                    seamless && !autoRollover && durMs != null -> (finMs - durMs).coerceAtLeast(startedMs)
                    else -> startedMs
                }
                val toMs = when {
                    durMs == null -> finMs.coerceAtLeast(fromMs)
                    seamless && abs(finMs - fromMs - durMs) <= SEAMLESS_SKEW_MS -> finMs
                    else -> fromMs + durMs
                }
                if (seamless) seamlessEndMs = toMs
                val startSecs = (fromMs / 1000L).coerceAtLeast(0L)
                val endSecs = (toMs / 1000L).coerceAtLeast(startSecs)
                if (dir != null) {
                    appendManifestEntry(
                        dir = dir,
                        fileName = outFile.name,
                        camera = cameraTag,
                        streamId = streamId,
                        autoRollover = autoRollover,
                        seamless = seamless,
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
                val activeCase = BitaidState.snapshot.callerActiveCase
                if (!activeCase.isNullOrBlank()) {
                    NativeBridge.queueEvidenceSegment(
                        activeCase,
                        outFile.absolutePath,
                        cameraTag,
                        streamId,
                        autoRollover,
                        digest,
                        startSecs,
                        endSecs,
                    )
                }
            }
        }.onFailure { logRec("could not hash ${outFile.name}: ${it.message}") }
    }

    /** Runs [action] once no stopped segment is still finalizing (polled every 50 ms, at least 250 ms,
     *  at most 3 s), so the camera is never unbound or reused under a file that is still being written. */
    private fun afterFinalized(since: Long, action: () -> Unit) {
        val waited = System.currentTimeMillis() - since
        if ((openRecordings.get() > 0 && waited < 3_000L) || waited < 250L) {
            mainHandler.postDelayed({ afterFinalized(since, action) }, 50L)
            return
        }
        if (openRecordings.get() > 0) logRec("rotation: segment still finalizing after 3 s; continuing")
        action()
    }

    private fun scheduleRotation() {
        rotateRunnable?.let { mainHandler.removeCallbacks(it) }
        val r = Runnable {
            if (stopping.get()) return@Runnable
            backRecording?.stop()
            backRecording = null
            frontRecording?.stop()
            frontRecording = null
            // Wait for the stopped segment(s) to finalize (max 3 s) before touching the camera: unbinding
            // for the front still while the muxer is still writing can leave that minute's file truncated.
            afterFinalized(System.currentTimeMillis()) {
                    if (stopping.get()) return@afterFinalized
                    val provider = cameraProvider
                    if (!isDualCamera && !frontStillDisabled && provider != null &&
                        autoStillsSent < AUTO_STILL_MAX_COUNT &&
                        (System.currentTimeMillis() - lastStillMs) >= STILL_MIN_INTERVAL_MS
                    ) {
                        val gapStart = SystemClock.elapsedRealtime()
                        snapOneQuickStill(provider, CameraSelector.DEFAULT_FRONT_CAMERA, "front", delaySendMs = 0L) { ok ->
                            if (stopping.get()) return@snapOneQuickStill
                            if (ok) {
                                autoStillsSent += 1
                                lastStillMs = System.currentTimeMillis()
                            }
                            if (!rebindBackVideo(provider)) {
                                val msg = "Stopped — failed to rebind back camera after front still"
                                logRec(msg)
                                stopSession(error = msg)
                                return@snapOneQuickStill
                            }
                            val gapMs = SystemClock.elapsedRealtime() - gapStart
                            logRec("rotation front still gap=${gapMs} ms (ok=$ok)")
                            startNextSegment(autoRollover = true)
                        }
                    } else {
                        startNextSegment(autoRollover = true)
                    }
            }
        }
        rotateRunnable = r
        mainHandler.postDelayed(r, SEGMENT_DURATION_MS)
    }

    /** Automatic scene-channel stills every 30 s for the first 5 minutes (10 max).
     *  Startup already captures front+back, so the periodic loop starts at +30 s.
     *  Continues silently even behind a duress PIN decoy screen. */
    private fun scheduleAutoStills() {
        stillRunnable?.let { mainHandler.removeCallbacks(it) }
        val r = object : Runnable {
            override fun run() {
                if (stopping.get() || autoStillsSent >= AUTO_STILL_MAX_COUNT) return
                captureAndSendStill(manual = false)
                autoStillsSent += 1
                if (autoStillsSent < AUTO_STILL_MAX_COUNT && !stopping.get()) {
                    mainHandler.postDelayed(this, AUTO_STILL_INTERVAL_MS)
                }
            }
        }
        stillRunnable = r
        mainHandler.postDelayed(r, AUTO_STILL_INTERVAL_MS)
    }

    private fun captureAndSendStill(manual: Boolean, requestedLens: String = "back") {
        if (stopping.get() || hashExecutor.isShutdown) return
        val nowMs = System.currentTimeMillis()
        if (nowMs - lastStillMs < STILL_MIN_INTERVAL_MS) {
            if (manual) logRec("still skipped (rate limit: wait 15 s)")
            return
        }
        val dir = sessionDir ?: return
        // Manual front still on single-camera phone: briefly rotate to front, snap, and rebind back.
        if (manual && requestedLens == "front" && !isDualCamera && !frontStillDisabled) {
            val provider = cameraProvider ?: return
            lastStillMs = nowMs
            val gapStart = SystemClock.elapsedRealtime()
            if (useSeamlessBack) {
                useSeamlessBack = false
                stopSeamlessRecorder(finalizeCurrent = true)
            } else {
                backRecording?.stop()
                backRecording = null
            }
            mainHandler.postDelayed(
                {
                    if (stopping.get()) return@postDelayed
                    snapOneQuickStill(provider, CameraSelector.DEFAULT_FRONT_CAMERA, "front", delaySendMs = 0L) { ok ->
                        if (stopping.get()) return@snapOneQuickStill
                        if (!rebindBackVideo(provider)) {
                            val msg = "Stopped — failed to rebind back camera after manual front still"
                            logRec(msg)
                            stopSession(error = msg)
                            return@snapOneQuickStill
                        }
                        val gapMs = SystemClock.elapsedRealtime() - gapStart
                        logRec("manual front still gap=${gapMs} ms (ok=$ok)")
                        startNextSegment(autoRollover = false)
                    }
                },
                200L,
            )
            return
        }
        val ic = imageCapture
        if (ic != null) {
            lastStillMs = nowMs
            if (manual && autoStillsSent < AUTO_STILL_MAX_COUNT) {
                // Push the next automatic still 30 s out so manual + auto never collide.
                stillRunnable?.let {
                    mainHandler.removeCallbacks(it)
                    mainHandler.postDelayed(it, AUTO_STILL_INTERVAL_MS)
                }
            }
            runCatching {
            ic.takePicture(
                hashExecutor,
                object : ImageCapture.OnImageCapturedCallback() {
                    override fun onCaptureSuccess(image: ImageProxy) {
                        try {
                            val rot = image.imageInfo.rotationDegrees
                            val rawBmp = image.toBitmap()
                            val bmp = if (rot != 0) {
                                val m = Matrix().apply { postRotate(rot.toFloat()) }
                                Bitmap.createBitmap(rawBmp, 0, 0, rawBmp.width, rawBmp.height, m, true).also {
                                    if (it !== rawBmp) rawBmp.recycle()
                                }
                            } else {
                                rawBmp
                            }
                            processAndDispatchStill(dir, bmp, "back", nowMs)
                        } catch (e: Throwable) {
                            // Throwable, not Exception: an OutOfMemoryError must cost one still, not the alert
                            logRec("still process failed: ${e.javaClass.simpleName} ${e.message}")
                        } finally {
                            image.close()
                        }
                    }

                    override fun onError(exception: ImageCaptureException) {
                        logRec("still capture failed: ${exception.message}")
                    }
                },
            )
            }.onFailure { logRec("still takePicture failed: ${it.message}") }
        } else {
            // Fallback for HALs that refused ImageCapture alongside VideoCapture: grab frame from newest .mp4
            val newestMp4 = dir.listFiles()
                ?.filter { it.name.startsWith("back_") && it.name.endsWith(".mp4") && it.length() > 0L }
                ?.maxByOrNull { it.lastModified() }
                ?: return
            lastStillMs = nowMs
            runCatching {
                hashExecutor.execute {
                    val mmr = MediaMetadataRetriever()
                    try {
                        mmr.setDataSource(newestMp4.absolutePath)
                        val bmp = mmr.getFrameAtTime(-1L, MediaMetadataRetriever.OPTION_CLOSEST_SYNC)
                        if (bmp != null) {
                            processAndDispatchStill(dir, bmp, "back", nowMs)
                        }
                    } catch (e: Throwable) {
                        logRec("still frame fallback failed: ${e.message}")
                    } finally {
                        runCatching { mmr.release() }
                    }
                }
            }
        }
    }

    private fun processAndDispatchStill(
        dir: File,
        src: Bitmap,
        cameraTag: String,
        atMs: Long,
        delaySendMs: Long = 0L,
    ) {
        try {
            val maxSide = 640
            val w = src.width
            val h = src.height
            val scaled = if (w > maxSide || h > maxSide) {
                val scale = maxSide.toFloat() / maxOf(w, h).toFloat()
                Bitmap.createScaledBitmap(
                    src,
                    (w * scale).toInt().coerceAtLeast(1),
                    (h * scale).toInt().coerceAtLeast(1),
                    true,
                )
            } else {
                src
            }
            var jpegBytes = ByteArray(0)
            for (q in listOf(70, 55, 40)) {
                val baos = ByteArrayOutputStream()
                scaled.compress(Bitmap.CompressFormat.JPEG, q, baos)
                jpegBytes = baos.toByteArray()
                if (jpegBytes.size <= STILL_MAX_RAW_BYTES) break
            }
            if (scaled !== src) scaled.recycle()
            src.recycle()
            if (jpegBytes.isEmpty() || jpegBytes.size > STILL_MAX_RAW_BYTES) {
                logRec("still dropped: compressed size ${jpegBytes.size} B exceeds cap")
                return
            }

            stillIndex += 1
            val stillFile = File(dir, "${cameraTag}_still_%04d.jpg".format(Locale.US, stillIndex))
            runCatching { stillFile.writeBytes(jpegBytes) }
            val sha = sha256BytesHex(jpegBytes)
            appendManifestStillEntry(dir, stillFile.name, cameraTag, atMs, jpegBytes.size.toLong(), sha)
            logRec("still captured ($cameraTag, ${jpegBytes.size} B, sha=${sha.take(12)})")
            if (testMode) return // nothing of a test recording is ever sent

            val b64 = Base64.encodeToString(jpegBytes, Base64.NO_WRAP)
            // Retry up to 30x (60 s) if callerActiveCase isn't set yet (e.g. startup front still
            // snapped right at alert press before Event::CallerActive arrives).
            val attempts = AtomicInteger(0)
            val dispatch = object : Runnable {
                override fun run() {
                    if (stopping.get()) return
                    val caseId = BitaidState.snapshot.callerActiveCase
                    if (!caseId.isNullOrBlank()) {
                        NativeBridge.sendSceneStill(caseId, cameraTag, sha, atMs / 1000L, b64)
                        logRec("still queued to scene ($cameraTag, ${jpegBytes.size} B, sha=${sha.take(12)})")
                    } else if (attempts.incrementAndGet() <= 30) {
                        mainHandler.postDelayed(this, 2_000L)
                    } else {
                        logRec("still not sent ($cameraTag): no active case after 60 s")
                    }
                }
            }
            if (delaySendMs > 0L) {
                mainHandler.postDelayed(dispatch, delaySendMs)
            } else {
                mainHandler.post(dispatch)
            }
        } catch (e: Throwable) {
            logRec("processAndDispatchStill failed: ${e.message}")
        }
    }

    private fun stopSession(error: String?) {
        if (!stopping.compareAndSet(false, true)) return
        rotateRunnable?.let { mainHandler.removeCallbacks(it) }
        rotateRunnable = null
        stillRunnable?.let { mainHandler.removeCallbacks(it) }
        stillRunnable = null
        if (useSeamlessBack) {
            useSeamlessBack = false
            stopSeamlessRecorder(finalizeCurrent = true)
        }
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
        if (testMode) {
            testMode = false
            // (after the last clip, on the same queue)
            runCatching { hashExecutor.execute { reportTest() } }
        }
        val waiting = alertWaiting
        if (waiting != null) {
            alertWaiting = null
            startSession(waiting)
            return
        }
        releaseWakeLock()
        ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    /** Whether the clips of a test recording follow each other: the clock between two changes of file against
     *  the length of the video in each. The first clip is left out, as the camera takes a while to open. */
    private fun reportTest() {
        val clips = clipTimes.toList()
        fun secs(ms: Long) = "%.1f s".format(Locale.US, ms / 1000.0)
        val lines = mutableListOf<String>()
        val unread = clips.count { it.durMs == null }
        val last = clips.lastOrNull()
        if (last == null) {
            lines += "PROBLEM: no clip was saved"
        } else {
            lines += "${clips.size} clips, ${secs(clips.sumOf { it.durMs ?: 0L })} of video"
            if (clips.size < 2) lines += "Too short to test: it never changed clips. Record for longer"
            val missing = clips.mapIndexed { i, c ->
                (if (i + 1 < clips.size) clips[i + 1].startedMs else c.finMs) - c.startedMs - (c.durMs ?: 0L)
            }.drop(1)
            if (missing.isNotEmpty() && unread == 0) {
                val worst = missing.max()
                val total = missing.sum().coerceAtLeast(0L)
                val ok = worst <= TEST_GAP_MS && total <= TEST_GAP_MS
                lines += (if (ok) "OK: no gap found" else "PROBLEM: video is missing") +
                    " (longest ${secs(worst.coerceAtLeast(0L))}, in total ${secs(total)})"
            }
            if (unread > 0) lines += "PROBLEM: $unread clip(s) cannot be read"
            val ordinary = clips.count { !it.seamless }
            lines += if (ordinary == 0) "The recorder without pauses worked all the time"
            else "PROBLEM: $ordinary of ${clips.size} clips came from the ordinary recorder, which pauses"
        }
        lines.forEach { logRec("test: $it") }
        BitaidState.update { it.copy(recording = it.recording.copy(testResult = lines.joinToString("\n"))) }
    }

    override fun onDestroy() {
        if (!stopping.get()) {
            // ended by the system: release what we can now, no waiting
            stopping.set(true)
            rotateRunnable?.let { mainHandler.removeCallbacks(it) }
            stillRunnable?.let { mainHandler.removeCallbacks(it) }
            useSeamlessBack = false
            stopSeamlessRecorder(finalizeCurrent = false)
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
        streamId: String,
        autoRollover: Boolean,
        seamless: Boolean,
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
                    .put("stream_id", streamId)
                    .put("auto_rollover", autoRollover)
                    .put("seamless", seamless)
                    .put("started_at_ms", startedMs)
                    .put("finalized_at_ms", finalizedMs)
                    .put("bytes", bytes)
                    .put("sha256", sha256),
            )
            runCatching { f.writeText(root.toString(2)) }
        }
    }

    private fun appendManifestStillEntry(
        dir: File,
        fileName: String,
        camera: String,
        atMs: Long,
        bytes: Long,
        sha256: String,
    ) {
        synchronized(manifestLock) {
            val f = File(dir, "manifest.json")
            val root = runCatching { JSONObject(f.readText()) }.getOrElse {
                JSONObject()
                    .put("folder", dir.name)
                    .put("created_at_ms", atMs)
                    .put("segments", JSONArray())
            }
            val arr = root.optJSONArray("stills") ?: JSONArray().also { root.put("stills", it) }
            arr.put(
                JSONObject()
                    .put("file", fileName)
                    .put("camera", camera)
                    .put("at_ms", atMs)
                    .put("bytes", bytes)
                    .put("sha256", sha256),
            )
            runCatching { f.writeText(root.toString(2)) }
        }
    }

    private fun sha256BytesHex(data: ByteArray): String {
        return try {
            MessageDigest.getInstance("SHA-256").digest(data).joinToString("") { "%02x".format(it) }
        } catch (_: Exception) {
            ""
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
        const val ACTION_SNAP_STILL = "com.bitaid.app.REC_SNAP_STILL"
        const val EXTRA_CASE_HINT = "case_hint"
        const val EXTRA_CAMERA_LENS = "camera_lens"
        const val EXTRA_TEST = "test"
        const val TEST_PREFIX = "test"
        /** Missing video a test recording lets pass, in one place or in total: the clock of a change of file is
         *  read when Android's notice of it arrives, a little after the change itself. */
        private const val TEST_GAP_MS = 1_000L

        private const val CHANNEL_ID = "bitaid_recording"
        private const val NOTIF_ID = 4202
        private const val SEGMENT_DURATION_MS = 60_000L
        // 500 kbps (~3.75 MB / 15 chunks per 60 s segment): keeps pace with Tor upload bandwidth.
        // 360p/lowest at ~300 kbps (~2.2 MB / 9 chunks per 60 s segment) so Tor upload keeps up.
        private const val TARGET_BITRATE_BPS = 300_000
        private const val SEAMLESS_AUDIO_BPS = 48_000
        // about 23 s at the full rate; a still scene, at a quarter of it, takes about 90 s to fill it
        private const val SEAMLESS_FILE_BYTES = 1_000_000L
        private const val SEAMLESS_FIRST_CHECK_MS = 5_000L
        private const val SEAMLESS_CHECK_MS = 10_000L
        private const val SEAMLESS_MAX_AGE_MS = 120_000L
        // below CLIP_DURATION_TOLERANCE_SECS, the difference with the video that the rules allow
        private const val SEAMLESS_SKEW_MS = 3_000L
        private const val MIN_FREE_MB = 500L
        private const val FINALIZE_WAIT_MS = 5_000L
        private const val QUICK_STILL_TIMEOUT_MS = 2_500L
        private const val STILL_MAX_RAW_BYTES = 42_000
        private const val STILL_MIN_INTERVAL_MS = 15_000L
        private const val AUTO_STILL_INTERVAL_MS = 30_000L
        private const val AUTO_STILL_MAX_COUNT = 10

        fun start(context: Context, caseHint: String = "", test: Boolean = false) {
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
                putExtra(EXTRA_TEST, test)
            }
            ContextCompat.startForegroundService(context, intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, RecordingService::class.java).apply {
                action = ACTION_STOP
            }
            runCatching { context.startService(intent) }
        }

        fun snapStill(context: Context, lens: String = "back") {
            val intent = Intent(context, RecordingService::class.java).apply {
                action = ACTION_SNAP_STILL
                putExtra(EXTRA_CAMERA_LENS, lens)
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

        /** The back-camera clips of a recording, in order. */
        fun clipsOf(context: Context, folderName: String): List<File> {
            val root = recordingsRoot(context)
            val dir = File(root, folderName)
            if (dir.parentFile?.canonicalPath != root.canonicalPath) return emptyList()
            return dir.listFiles().orEmpty()
                .filter { it.name.startsWith("back_") && it.name.endsWith(".mp4") && it.length() > 0L }
                .sortedBy { it.name }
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
