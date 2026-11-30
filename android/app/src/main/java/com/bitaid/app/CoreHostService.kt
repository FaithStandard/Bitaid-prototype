package com.bitaid.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.os.Build
import android.os.IBinder
import androidx.core.app.NotificationCompat
import org.json.JSONObject
import java.io.File

data class CoreHostState(
    val running: Boolean = false,
    val dashboardUrl: String = "",
    val lanCode: String = "",
    val corePubkey: String = "",
    val error: String = "",
)

object CoreHostStore {
    @Volatile
    var state: CoreHostState = CoreHostState()
        private set

    private val listeners = mutableSetOf<(CoreHostState) -> Unit>()

    fun addListener(l: (CoreHostState) -> Unit) {
        synchronized(listeners) { listeners.add(l) }
        l(state)
    }

    fun removeListener(l: (CoreHostState) -> Unit) {
        synchronized(listeners) { listeners.remove(l) }
    }

    fun update(next: CoreHostState) {
        state = next
        val copy = synchronized(listeners) { listeners.toList() }
        copy.forEach { it(next) }
    }
}

/**
 * Foreground service hosting the embedded Bitaid Core daemon on a recycled Android phone
 * (`design/core_app.md`): keeps `core_identity.hex`, `own.keys`, and `proof_cache/` on
 * internal flash (`noBackupFilesDir/bitaid-core`) and exposes the local Core dashboard.
 */
class CoreHostService : Service() {

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                NativeBridge.stopCoreApp()
                CoreHostStore.update(CoreHostState())
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START -> {
                // Loopback (127.0.0.1) is strictly the default so the per-run secret never crosses Wi-Fi in cleartext.
                val lan = intent.getBooleanExtra(EXTRA_LAN, false)
                val rpcUrl = intent.getStringExtra(EXTRA_RPC_URL).orEmpty()
                val onionPeer = intent.getStringExtra(EXTRA_ONION_PEER).orEmpty()
                val tipSources = intent.getStringExtra(EXTRA_TIP_SOURCES).orEmpty()
                val poolKey = intent.getStringExtra(EXTRA_POOL_KEY).orEmpty()
                startCore(lan, rpcUrl, onionPeer, tipSources, poolKey)
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    private fun startCore(
        lan: Boolean,
        rpcUrl: String,
        onionPeer: String,
        tipSources: String,
        poolKey: String,
    ) {
        ensureChannel()
        startForeground(NOTIF_ID, buildNotification("Starting Bitaid Core…"))

        val dataDir = File(noBackupFilesDir, "bitaid-core").apply { mkdirs() }
        val cfg = JSONObject().apply {
            put("data_dir", dataDir.absolutePath)
            put("lan", lan)
            put("http_bind", if (lan) "0.0.0.0:7490" else "127.0.0.1:7490")
            put("rpc_url", rpcUrl)
            put("onion_peer", onionPeer)
            put("tip_sources", tipSources)
            put("pinned_pool_key", poolKey)
            put("tier2_bind", if (rpcUrl.isNotBlank()) "127.0.0.1:7482" else "")
        }
        val raw = NativeBridge.startCoreApp(cfg.toString())
        val obj = runCatching { JSONObject(raw) }.getOrNull()
        val err = obj?.optString("error", "").orEmpty()
        if (err.isNotEmpty() || obj == null) {
            CoreHostStore.update(CoreHostState(running = false, error = err.ifBlank { "Failed to start Core" }))
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }
        val url = obj.optString("dashboard_url", "http://127.0.0.1:7490/")
        val code = obj.optString("lan_code", "")
        val pubkey = obj.optString("core_pubkey", "")
        CoreHostStore.update(
            CoreHostState(
                running = true,
                dashboardUrl = url,
                lanCode = code,
                corePubkey = pubkey,
            ),
        )
        val detail = if (code.isNotBlank()) "Running on :7490 · LAN code $code" else "Running on 127.0.0.1:7490"
        val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIF_ID, buildNotification(detail))
    }

    override fun onDestroy() {
        NativeBridge.stopCoreApp()
        CoreHostStore.update(CoreHostState())
        super.onDestroy()
    }

    private fun ensureChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
            val ch = NotificationChannel(
                CHANNEL_ID,
                "Bitaid Core Home Node",
                NotificationManager.IMPORTANCE_LOW,
            )
            nm.createNotificationChannel(ch)
        }
    }

    private fun buildNotification(text: String): Notification {
        val openIntent = Intent(this, CoreDashboardActivity::class.java)
        val openPi = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        val stopIntent = Intent(this, CoreHostService::class.java).apply { action = ACTION_STOP }
        val stopPi = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_idle_lock)
            .setContentTitle("Bitaid Core")
            .setContentText(text)
            .setOngoing(true)
            .setContentIntent(openPi)
            .addAction(0, "Stop", stopPi)
            .build()
    }

    companion object {
        const val ACTION_START = "com.bitaid.app.CORE_START"
        const val ACTION_STOP = "com.bitaid.app.CORE_STOP"
        const val EXTRA_LAN = "lan"
        const val EXTRA_RPC_URL = "rpc_url"
        const val EXTRA_ONION_PEER = "onion_peer"
        const val EXTRA_TIP_SOURCES = "tip_sources"
        const val EXTRA_POOL_KEY = "pool_key"
        private const val CHANNEL_ID = "bitaid_core_host"
        private const val NOTIF_ID = 7490
    }
}
