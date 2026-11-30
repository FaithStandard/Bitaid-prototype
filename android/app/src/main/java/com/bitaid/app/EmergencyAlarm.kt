package com.bitaid.app

import android.content.Context
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioManager
import android.media.AudioTrack
import android.os.Build
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.PI
import kotlin.math.sin

/**
 * Responder emergency alert alarm (`handoff/to-neon/2026-11-30-offer-alarm-permissions.md` §2):
 * - Repeating emergency vibration pattern (`VibrationEffect.createWaveform(..., 0)`).
 * - Synthesized urgent dual-tone alarm played on `USAGE_ALARM` (bypasses silent mode; zero
 *   network calls, zero external audio assets).
 * - Stops immediately on first touch, Accept, Pass, or alert expiry.
 */
object EmergencyAlarm {
    private val active = AtomicBoolean(false)
    @Volatile
    private var audioThread: Thread? = null
    @Volatile
    private var activeTrack: AudioTrack? = null

    fun start(context: Context) {
        if (!active.compareAndSet(false, true)) return
        val appCtx = context.applicationContext
        startVibration(appCtx)
        startAlarmTone()
    }

    fun stop(context: Context) {
        if (!active.compareAndSet(true, false)) return
        stopVibration(context.applicationContext)
        runCatching { activeTrack?.pause() }
        runCatching { activeTrack?.flush() }
        runCatching { activeTrack?.stop() }
        runCatching { activeTrack?.release() }
        activeTrack = null
        audioThread?.interrupt()
        audioThread = null
    }

    fun isAlarmVolumeZero(context: Context): Boolean {
        val am = context.getSystemService(Context.AUDIO_SERVICE) as? AudioManager ?: return false
        return am.getStreamVolume(AudioManager.STREAM_ALARM) == 0
    }

    @Suppress("DEPRECATION")
    private fun getVibrator(context: Context): Vibrator? {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val vm = context.getSystemService(Context.VIBRATOR_MANAGER_SERVICE) as? VibratorManager
            vm?.defaultVibrator
        } else {
            context.getSystemService(Context.VIBRATOR_SERVICE) as? Vibrator
        }
    }

    private fun startVibration(context: Context) {
        runCatching {
            val v = getVibrator(context) ?: return
            if (!v.hasVibrator()) return
            val pattern = longArrayOf(0L, 420L, 180L, 420L, 580L)
            v.vibrate(VibrationEffect.createWaveform(pattern, 0))
        }
    }

    private fun stopVibration(context: Context) {
        runCatching { getVibrator(context)?.cancel() }
    }

    /**
     * Synthesizes a 1-second dual-tone urgent alarm PCM buffer (880 Hz -> 1175 Hz pulses with brief
     * silence) and loops it on `AudioAttributes.USAGE_ALARM` until `stop()` is called.
     */
    private fun startAlarmTone() {
        val t = Thread({
            runCatching {
                val sampleRate = 16_000
                val totalSamples = sampleRate // 1.0 s cycle
                val pcm = ShortArray(totalSamples)
                for (i in 0 until totalSamples) {
                    val sec = i.toDouble() / sampleRate.toDouble()
                    val freq = when {
                        sec < 0.22 -> 880.0
                        sec < 0.28 -> 0.0
                        sec < 0.50 -> 1175.0
                        sec < 0.56 -> 0.0
                        sec < 0.78 -> 880.0
                        else -> 0.0
                    }
                    if (freq > 0.0) {
                        val amp = 0.65 * Short.MAX_VALUE
                        pcm[i] = (sin(2.0 * PI * freq * sec) * amp).toInt().toShort()
                    } else {
                        pcm[i] = 0
                    }
                }

                val attrs = AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_ALARM)
                    .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                    .build()
                val fmt = AudioFormat.Builder()
                    .setSampleRate(sampleRate)
                    .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                    .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
                    .build()
                val bufBytes = maxOf(
                    pcm.size * 2,
                    AudioTrack.getMinBufferSize(
                        sampleRate,
                        AudioFormat.CHANNEL_OUT_MONO,
                        AudioFormat.ENCODING_PCM_16BIT,
                    ),
                )
                val track = AudioTrack.Builder()
                    .setAudioAttributes(attrs)
                    .setAudioFormat(fmt)
                    .setTransferMode(AudioTrack.MODE_STREAM)
                    .setBufferSizeInBytes(bufBytes)
                    .build()
                activeTrack = track
                track.play()
                while (active.get() && !Thread.currentThread().isInterrupted) {
                    val wrote = track.write(pcm, 0, pcm.size)
                    if (wrote < 0) break
                }
            }
        }, "bitaid-emergency-alarm")
        t.isDaemon = true
        audioThread = t
        t.start()
    }
}
