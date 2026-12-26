package com.bitaid.app

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import androidx.core.content.ContextCompat
import org.json.JSONObject

/**
 * Auto-resumes the last active Bitaid role (`caller` or `responder`) after a phone reboot once
 * credential-encrypted storage / Android Keystore is unlocked (`ACTION_BOOT_COMPLETED`).
 *
 * Only starts the node service (`BitaidService`, `specialUse` FGS — never camera/microphone on boot,
 * complying with Android 14/15 FGS restrictions). Requires MIUI Autostart on Xiaomi devices.
 */
class BitaidBootReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }
        val prefs = context.getSharedPreferences("bitaid_ui_prefs", Context.MODE_PRIVATE)
        val raw = prefs.getString(BitaidService.PREF_BOOT_RESUME_CONFIG, null)?.trim().orEmpty()
        if (raw.isEmpty()) return

        val obj = runCatching { JSONObject(raw) }.getOrNull() ?: return
        val role = obj.optString("role", "")
        if (role != "caller" && role != "responder") return

        val hasLoc = obj.optBoolean("has_loc", false)
        val lat = obj.optDouble("lat", Double.NaN)
        val lon = obj.optDouble("lon", Double.NaN)
        val validLoc = hasLoc && lat.isFinite() && lon.isFinite() && lat in -90.0..90.0 && lon in -180.0..180.0
        if (role == "responder" && !validLoc) {
            return
        }

        val svc = Intent(context, BitaidService::class.java).apply {
            this.action = if (role == "caller") {
                BitaidService.ACTION_START_CALLER
            } else {
                BitaidService.ACTION_START_RESPONDER
            }
            putExtra(BitaidService.EXTRA_RESTORED_AFTER_BOOT, true)
            putExtra(BitaidService.EXTRA_NAME, obj.optString("name", role))
            putExtra(BitaidService.EXTRA_PEER, obj.optString("peer", ""))
            putExtra(BitaidService.EXTRA_CORE_KEY, obj.optString("core_key", ""))
            putExtra(BitaidService.EXTRA_TIP_SOURCES, obj.optString("tip_sources", ""))
            putExtra(BitaidService.EXTRA_ANCHOR, obj.optString("anchor", ""))
            putExtra(BitaidService.EXTRA_BOND_COLD_KEY, obj.optString("bond_cold_key", ""))
            putExtra(BitaidService.EXTRA_BOND_COLD_ORIGIN, obj.optString("bond_cold_origin", ""))
            putExtra(BitaidService.EXTRA_WALLET, obj.optString("wallet", "w"))
            putExtra(BitaidService.EXTRA_POOL, obj.optString("pool", "bitaid"))
            putExtra(BitaidService.EXTRA_SAT_SCALE, obj.optString("sat_scale", "1"))
            putExtra(BitaidService.EXTRA_TIME_SCALE, obj.optString("time_scale", "1"))
            putExtra(BitaidService.EXTRA_HAS_LOC, validLoc)
            if (validLoc) {
                putExtra(BitaidService.EXTRA_LAT, lat)
                putExtra(BitaidService.EXTRA_LON, lon)
            }
            putExtra(BitaidService.EXTRA_AUTO_ACCEPT, obj.optBoolean("auto_accept", false))
            putExtra(BitaidService.EXTRA_REACH_M, obj.optLong("reach_m", 1500L))
            putExtra(BitaidService.EXTRA_TRAVEL_MODE, obj.optString("travel_mode", "walk"))
            putExtra(BitaidService.EXTRA_MAX_DISTANCE_M, obj.optLong("max_distance_m", 0L))
            putExtra(BitaidService.EXTRA_MIN_DEPOSIT, obj.optLong("min_deposit", 0L))
            putExtra(BitaidService.EXTRA_MIN_REWARD, obj.optLong("min_reward", 0L))
            putExtra(BitaidService.EXTRA_MIN_BOUNTY, obj.optLong("min_bounty", 1L))
            putExtra(BitaidService.EXTRA_TWOFA_SCHEME, obj.optString("twofa_scheme", "bip340"))
            putExtra(BitaidService.EXTRA_TWOFA_PUBKEY, obj.optString("twofa_pubkey", ""))
            putExtra(BitaidService.EXTRA_TWOFA_CREDENTIAL_ID, obj.optString("twofa_credential_id", ""))
            putExtra(BitaidService.EXTRA_TWOFA_RP_ID, obj.optString("twofa_rp_id", "bitaid"))
            putExtra(BitaidService.EXTRA_TWOFA_DERIVATION_PATH, obj.optString("twofa_derivation_path", ""))
            putExtra(BitaidService.EXTRA_CALLER_DEPOSIT, obj.optLong("caller_deposit", 100_000L))
            putExtra(BitaidService.EXTRA_CALLER_BOUNTY, obj.optLong("caller_bounty", 300_000L))
            putExtra(BitaidService.EXTRA_CALLER_INTERVENER_PCT, obj.optInt("caller_intervener_pct", 70))
            putExtra(BitaidService.EXTRA_CALLER_CAPTURE_PCT, obj.optInt("caller_capture_pct", 50).coerceIn(0, 50))
            putExtra(BitaidService.EXTRA_CALLER_REWARD, obj.optLong("caller_reward", 600_000L))
            putExtra(BitaidService.EXTRA_CALLER_SEAT_CLASS, obj.optString("caller_seat_class", ""))
        }
        runCatching { ContextCompat.startForegroundService(context, svc) }
    }
}
