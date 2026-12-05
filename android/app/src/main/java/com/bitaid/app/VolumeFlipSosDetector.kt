package com.bitaid.app

import android.content.Context
import android.hardware.Sensor
import android.hardware.SensorEvent
import android.hardware.SensorEventListener
import android.hardware.SensorManager
import android.media.AudioManager
import android.media.VolumeProvider
import android.media.session.MediaSession
import android.media.session.PlaybackState
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import kotlin.math.abs
import kotlin.math.atan2
import kotlin.math.sqrt

/**
 * Off-screen / lock-screen SOS trigger (4b): while caller-ready, holds a silent `MediaSession`
 * so Volume-Up presses arrive even with the screen off or locked. Only when Volume-Up is pressed
 * does it register a gyroscope (or accelerometer fallback) listener for 4 seconds; two flips
 * (>= 70 deg rotation or portrait <-> landscape transitions) within 4 s fire SOS.
 *
 * Zero sensor battery cost when Volume-Up is not pressed.
 */
class VolumeFlipSosDetector(
    private val context: Context,
    private val onTrigger: () -> Unit,
) {
    private val mainHandler = Handler(Looper.getMainLooper())
    private var audioManager: AudioManager? = null
    private var session: MediaSession? = null
    private var sensorManager: SensorManager? = null
    private var sensorListener: SensorEventListener? = null
    private var windowStopRunnable: Runnable? = null

    private var activeWindow = false
    private var flipCount = 0
    private var lastFlipMs = 0L
    private var accumDeg = 0.0
    private var lastGyroNs = 0L
    private var lastOrient: Int = 0 // 0=unknown, 1=portrait, 2=landscape

    fun start() {
        if (session != null) return
        audioManager = context.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
        val sm = context.getSystemService(Context.SENSOR_SERVICE) as? SensorManager
        sensorManager = sm
        try {
            val ms = MediaSession(context, "BitaidSosVol")
            val state = PlaybackState.Builder()
                .setActions(PlaybackState.ACTION_PLAY or PlaybackState.ACTION_PAUSE)
                .setState(PlaybackState.STATE_PLAYING, 0L, 0f)
                .build()
            ms.setPlaybackState(state)
            ms.setPlaybackToRemote(
                object : VolumeProvider(VOLUME_CONTROL_RELATIVE, 100, 50) {
                    override fun onAdjustVolume(direction: Int) {
                        val am = audioManager
                        // Always forward normal volume key presses to the system stream so
                        // ringer/media volume keeps working normally while caller-ready.
                        if (direction == AudioManager.ADJUST_RAISE || direction == AudioManager.ADJUST_LOWER) {
                            runCatching {
                                am?.adjustSuggestedStreamVolume(
                                    direction,
                                    AudioManager.USE_DEFAULT_STREAM_TYPE,
                                    AudioManager.FLAG_SHOW_UI,
                                )
                            }
                        }
                        // Do not arm flip detection while real media is actively playing.
                        if (am?.isMusicActive == true) {
                            return
                        }
                        if (direction == AudioManager.ADJUST_RAISE) {
                            mainHandler.post { onVolumeUpDetected() }
                        }
                    }
                },
            )
            ms.isActive = true
            session = ms
            logVol("MediaSession active (caller-ready; listening for Volume-Up + double flip)")
        } catch (e: Exception) {
            logVol("MediaSession start failed: ${e.message}")
        }
    }

    fun stop() {
        stopSensorWindow(reason = null)
        session?.let { ms ->
            runCatching {
                ms.isActive = false
                ms.release()
            }
            logVol("MediaSession stopped")
        }
        session = null
    }

    private fun onVolumeUpDetected() {
        if (BitaidState.snapshot.status != ServiceStatus.CALLER_READY || BitaidState.snapshot.callerSending) {
            return
        }
        if (activeWindow) {
            // Extend window slightly if Volume-Up is still being held/repeated
            scheduleWindowExpiry()
            return
        }
        val sm = sensorManager ?: return
        val gyro = sm.getDefaultSensor(Sensor.TYPE_GYROSCOPE)
        val accel = sm.getDefaultSensor(Sensor.TYPE_ACCELEROMETER)
        val chosen = gyro ?: accel
        if (chosen == null) {
            logVol("volume_up detected, but no gyroscope or accelerometer available")
            return
        }
        activeWindow = true
        flipCount = 0
        lastFlipMs = 0L
        accumDeg = 0.0
        lastGyroNs = 0L
        lastOrient = 0

        val listener = object : SensorEventListener {
            override fun onSensorChanged(event: SensorEvent) {
                if (!activeWindow) return
                val nowMs = SystemClock.elapsedRealtime()
                if (event.sensor.type == Sensor.TYPE_GYROSCOPE) {
                    if (lastGyroNs != 0L) {
                        val dt = ((event.timestamp - lastGyroNs).coerceAtLeast(0L)) / 1_000_000_000.0
                        if (dt in 0.001..0.5) {
                            val wx = event.values[0].toDouble()
                            val wy = event.values[1].toDouble()
                            val wz = event.values[2].toDouble()
                            val radPerSec = sqrt(wx * wx + wy * wy + wz * wz)
                            accumDeg += Math.toDegrees(radPerSec * dt)
                            if (accumDeg >= FLIP_THRESHOLD_DEG && (nowMs - lastFlipMs) >= FLIP_DEBOUNCE_MS) {
                                accumDeg = 0.0
                                recordFlip(nowMs)
                            }
                        }
                    }
                    lastGyroNs = event.timestamp
                } else if (event.sensor.type == Sensor.TYPE_ACCELEROMETER) {
                    val ax = event.values[0].toDouble()
                    val ay = event.values[1].toDouble()
                    val angle = abs(Math.toDegrees(atan2(ax, ay)))
                    val orient = when {
                        angle < 25.0 || angle > 155.0 -> 1 // portrait
                        angle in 65.0..115.0 -> 2 // landscape
                        else -> lastOrient
                    }
                    if (lastOrient != 0 && orient != 0 && orient != lastOrient &&
                        (nowMs - lastFlipMs) >= FLIP_DEBOUNCE_MS
                    ) {
                        recordFlip(nowMs)
                    }
                    if (orient != 0) lastOrient = orient
                }
            }

            override fun onAccuracyChanged(sensor: Sensor?, accuracy: Int) {}
        }

        sensorListener = listener
        val ok = sm.registerListener(listener, chosen, SensorManager.SENSOR_DELAY_GAME)
        logVol("volume_up detected; sensor=${chosen.name} registered=$ok (4 s window)")
        if (!ok) {
            stopSensorWindow(reason = "sensor register failed")
            return
        }
        scheduleWindowExpiry()
    }

    private fun recordFlip(nowMs: Long) {
        flipCount += 1
        lastFlipMs = nowMs
        logVol("flip #$flipCount detected")
        if (flipCount >= REQUIRED_FLIPS) {
            logVol("double-flip confirmed — firing SOS")
            stopSensorWindow(reason = null)
            onTrigger()
        }
    }

    private fun scheduleWindowExpiry() {
        windowStopRunnable?.let { mainHandler.removeCallbacks(it) }
        val r = Runnable {
            stopSensorWindow(reason = "window expired (flips=$flipCount)")
        }
        windowStopRunnable = r
        mainHandler.postDelayed(r, WINDOW_MS)
    }

    private fun stopSensorWindow(reason: String?) {
        windowStopRunnable?.let { mainHandler.removeCallbacks(it) }
        windowStopRunnable = null
        sensorListener?.let { l ->
            runCatching { sensorManager?.unregisterListener(l) }
        }
        sensorListener = null
        if (activeWindow && reason != null) {
            logVol(reason)
        }
        activeWindow = false
    }

    private fun logVol(msg: String) {
        BitaidState.update { cur ->
            cur.copy(logs = (cur.logs + "[sos-vol] $msg").takeLast(200))
        }
    }

    companion object {
        private const val WINDOW_MS = 4_000L
        private const val FLIP_THRESHOLD_DEG = 70.0
        private const val FLIP_DEBOUNCE_MS = 250L
        private const val REQUIRED_FLIPS = 2
    }
}
