package com.bitaid.app

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.media.MediaPlayer
import android.media.MediaRecorder
import android.os.Build
import android.util.Base64
import androidx.core.content.ContextCompat
import java.io.File
import java.security.MessageDigest

/**
 * Lightweight PTT voice clip helper (<= 15 s, AAC 16 kbps ~30 KB) for the tactical scene channel
 * (`scene_key`: seated units + caller only). Uses Android's built-in MediaRecorder/MediaPlayer
 * with zero external dependencies and guards all calls so audio failures never crash the node.
 */
object SceneVoiceRecorder {
    private const val MAX_RAW_BYTES = 42_000

    private var recorder: MediaRecorder? = null
    private var outFile: File? = null
    private var startedMs: Long = 0L
    private var activePlayer: MediaPlayer? = null

    fun start(context: Context): Boolean {
        val hasMic = ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.RECORD_AUDIO,
        ) == PackageManager.PERMISSION_GRANTED
        if (!hasMic) return false
        cancel()
        return runCatching {
            val f = File(context.cacheDir, "scene_ptt_${System.currentTimeMillis()}.m4a")
            val r = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                MediaRecorder(context)
            } else {
                @Suppress("DEPRECATION")
                MediaRecorder()
            }
            r.setAudioSource(MediaRecorder.AudioSource.MIC)
            r.setOutputFormat(MediaRecorder.OutputFormat.MPEG_4)
            r.setAudioEncoder(MediaRecorder.AudioEncoder.AAC)
            r.setAudioEncodingBitRate(16_000)
            r.setAudioSamplingRate(16_000)
            r.setMaxDuration(15_000)
            r.setOutputFile(f.absolutePath)
            r.prepare()
            r.start()
            recorder = r
            outFile = f
            startedMs = System.currentTimeMillis()
            true
        }.getOrElse {
            cancel()
            false
        }
    }

    fun stopAndSend(caseId: String): Int {
        val r = recorder ?: return 0
        val f = outFile
        val elapsedSecs = (((System.currentTimeMillis() - startedMs).coerceAtLeast(1000L)) / 1000L)
            .toInt()
            .coerceIn(1, 15)
        recorder = null
        outFile = null
        runCatching { r.stop() }
        runCatching { r.release() }
        if (f == null || !f.exists()) return 0
        return runCatching {
            val bytes = f.readBytes()
            runCatching { f.delete() }
            if (bytes.isEmpty() || bytes.size > MAX_RAW_BYTES) return 0
            val sha = MessageDigest.getInstance("SHA-256")
                .digest(bytes)
                .joinToString("") { "%02x".format(it) }
            val b64 = Base64.encodeToString(bytes, Base64.NO_WRAP)
            NativeBridge.sendSceneVoice(caseId, elapsedSecs, sha, b64)
            elapsedSecs
        }.getOrDefault(0)
    }

    fun cancel() {
        recorder?.let { r ->
            runCatching { r.stop() }
            runCatching { r.release() }
        }
        recorder = null
        outFile?.let { runCatching { it.delete() } }
        outFile = null
    }

    fun playBase64(context: Context, audioB64: String) {
        runCatching {
            activePlayer?.let { p ->
                runCatching { p.stop() }
                runCatching { p.release() }
            }
            activePlayer = null
            val bytes = Base64.decode(audioB64, Base64.DEFAULT)
            if (bytes.isEmpty()) return
            val tmp = File(context.cacheDir, "scene_play_${System.currentTimeMillis()}.m4a")
            tmp.writeBytes(bytes)
            val mp = MediaPlayer().apply {
                setDataSource(tmp.absolutePath)
                setOnCompletionListener { p ->
                    runCatching { p.release() }
                    runCatching { tmp.delete() }
                    if (activePlayer === p) activePlayer = null
                }
                prepare()
                start()
            }
            activePlayer = mp
        }
    }
}
