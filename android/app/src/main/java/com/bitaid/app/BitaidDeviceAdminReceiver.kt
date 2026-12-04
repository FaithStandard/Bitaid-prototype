package com.bitaid.app

import android.app.admin.DeviceAdminReceiver
import android.content.Context
import android.content.Intent
import android.os.UserHandle

/**
 * Opt-in failed-unlock silent duress trigger (4c): when enabled by the user in Settings
 * (off by default), N failed lock-screen unlock attempts within T seconds (default 3 in 10 s)
 * silently fire a duress SOS (no visible UI change, neutral recording notification).
 */
class BitaidDeviceAdminReceiver : DeviceAdminReceiver() {

    override fun onPasswordFailed(context: Context, intent: Intent, user: UserHandle) {
        // minSdk is 26, where the 3-arg overload is always invoked (and super delegates to the
        // deprecated 2-arg overload), so handling only here avoids double-counting a single failure.
        handleFailedUnlock(context)
    }

    private fun handleFailedUnlock(context: Context) {
        val prefs = context.getSharedPreferences("bitaid_ui_prefs", Context.MODE_PRIVATE)
        if (!prefs.getBoolean(PREF_ENABLED, false)) return
        if (BitaidState.snapshot.status != ServiceStatus.CALLER_READY || BitaidState.snapshot.callerSending) {
            return
        }
        val needCount = prefs.getInt(PREF_COUNT, DEFAULT_COUNT).coerceIn(2, 6)
        val windowMs = prefs.getInt(PREF_WINDOW_SECS, DEFAULT_WINDOW_SECS).coerceIn(5, 30) * 1000L
        val now = System.currentTimeMillis()
        synchronized(failTimes) {
            failTimes.add(now)
            failTimes.removeAll { (now - it) > windowMs }
            if (failTimes.size >= needCount) {
                failTimes.clear()
                val svc = Intent(context, BitaidService::class.java).apply {
                    action = BitaidService.ACTION_TRIGGER_SOS
                    putExtra(BitaidService.EXTRA_TRIGGER_KIND, "failed_unlock_duress")
                    putExtra(BitaidService.EXTRA_SILENT_DURESS, true)
                }
                runCatching { context.startService(svc) }
            }
        }
    }

    companion object {
        const val PREF_ENABLED = "duress_failed_unlock_enabled"
        const val PREF_COUNT = "duress_failed_unlock_count"
        const val PREF_WINDOW_SECS = "duress_failed_unlock_window_secs"
        private const val DEFAULT_COUNT = 3
        private const val DEFAULT_WINDOW_SECS = 10
        private val failTimes = mutableListOf<Long>()
    }
}
