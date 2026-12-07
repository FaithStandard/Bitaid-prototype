package com.bitaid.app

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Handler
import android.os.Looper
import org.json.JSONArray
import org.json.JSONObject
import java.nio.charset.StandardCharsets

/**
 * Spec §7.1 / Appendix B.4 (PR #56) — Phone-side Payout Address Queue & Reservation Map.
 *
 * Security invariants:
 * - Zero xpub/tpub or master descriptor is ever stored on the phone; only a bounded batch
 *   of unused derived addresses (default 20) synced from the Home Node / watch-only account.
 * - Persisted encrypted via `KeystoreSecretStore` (`payout_queue_v1`) under `noBackupFilesDir`.
 * - `reserveForCase(caseId)` is idempotent: two concurrent cases never share an address.
 * - `releaseCase(caseId)` returns the address to the unused pool if a case closes unpaid
 *   (no index burn on cancelled/unpaid alerts).
 * - `markSettledAndPurge(caseId)` deletes the settled payout address from the phone so a
 *   lost/seized device never exposes historical payout addresses.
 * - `needsRefill()` signals when `<= REFILL_THRESHOLD` (5) unused addresses remain, but
 *   NEVER blocks Accept (if empty, caller falls back gracefully and prompts refill after).
 */
class PayoutAddressQueue(private val store: KeystoreSecretStore) {

    data class QueueSnapshot(
        val unusedCount: Int,
        val reservedCount: Int,
        val nextAddress: String?,
        val accountIndex: Int,
        val nextIndex: Int,
        val needsRefill: Boolean,
    )

    private val lock = Any()
    private val unused = ArrayDeque<String>()
    private val reserved = LinkedHashMap<String, String>() // caseId -> address
    private var accountIndex: Int = 0
    private var nextIndex: Int = 0

    init {
        loadLocked()
    }

    fun snapshot(): QueueSnapshot = synchronized(lock) {
        QueueSnapshot(
            unusedCount = unused.size,
            reservedCount = reserved.size,
            nextAddress = unused.firstOrNull(),
            accountIndex = accountIndex,
            nextIndex = nextIndex,
            needsRefill = unused.size <= REFILL_THRESHOLD,
        )
    }

    /** Replaces or tops up the unused address batch (deduplicating against already-reserved). */
    fun importBatch(addresses: List<String>, acctIdx: Int = accountIndex, startIdx: Int = nextIndex): QueueSnapshot =
        synchronized(lock) {
            val activeReserved = reserved.values.toSet()
            val existing = unused.toSet()
            for (raw in addresses) {
                val a = raw.trim()
                if (a.length in 14..120 && a !in activeReserved && a !in existing) {
                    unused.addLast(a)
                }
            }
            accountIndex = acctIdx
            nextIndex = startIdx
            persistLocked()
            snapshot()
        }

    /** Reserves a unique address for `caseId` (idempotent). Returns `null` if queue is empty (never throws/blocks). */
    fun reserveForCase(caseId: String): String? = synchronized(lock) {
        reserved[caseId]?.let { return it }
        val addr = unused.removeFirstOrNull() ?: return null
        reserved[caseId] = addr
        nextIndex += 1
        persistLocked()
        addr
    }

    /** Frees a reserved address back to the unused queue when a case closes without paying out. */
    fun releaseCase(caseId: String): Boolean = synchronized(lock) {
        val addr = reserved.remove(caseId) ?: return false
        unused.addFirst(addr)
        if (nextIndex > 0) nextIndex -= 1
        persistLocked()
        true
    }

    /** Purges a settled case's payout address from the phone immediately after settlement. */
    fun markSettledAndPurge(caseId: String): Boolean = synchronized(lock) {
        val removed = reserved.remove(caseId) != null
        if (removed) persistLocked()
        removed
    }

    /** Peeks the next unused address for Solicit Reclaim preview without consuming it. */
    fun peekNextForReclaim(): String? = synchronized(lock) {
        unused.firstOrNull()
    }

    private fun loadLocked() {
        val raw = try {
            store.get(SECRET_NAME)
        } catch (_: Exception) {
            null
        } ?: return
        try {
            val obj = JSONObject(String(raw, StandardCharsets.UTF_8))
            accountIndex = obj.optInt("account_index", 0)
            nextIndex = obj.optInt("next_index", 0)
            unused.clear()
            val arr = obj.optJSONArray("unused")
            if (arr != null) {
                for (i in 0 until arr.length()) {
                    val s = arr.optString(i).trim()
                    if (s.isNotEmpty()) unused.addLast(s)
                }
            }
            reserved.clear()
            val resObj = obj.optJSONObject("reserved")
            if (resObj != null) {
                val keys = resObj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    val v = resObj.optString(k).trim()
                    if (v.isNotEmpty()) reserved[k] = v
                }
            }
        } catch (_: Exception) {
            // Corrupt queue metadata: start empty rather than crashing UI.
        }
    }

    private fun persistLocked() {
        val obj = JSONObject()
        obj.put("account_index", accountIndex)
        obj.put("next_index", nextIndex)
        val arr = JSONArray()
        for (a in unused) arr.put(a)
        obj.put("unused", arr)
        val resObj = JSONObject()
        for ((k, v) in reserved) resObj.put(k, v)
        obj.put("reserved", resObj)
        store.put(SECRET_NAME, obj.toString().toByteArray(StandardCharsets.UTF_8))
    }

    companion object {
        const val SECRET_NAME = "payout_queue_v1"
        const val REFILL_THRESHOLD = 5

        /**
         * Wipes the Android clipboard after `delayMs` (default 30s) when handling sensitive
         * descriptor/reclaim/pairing material so other apps cannot harvest it later.
         */
        fun scheduleClipboardWipe(context: Context, delayMs: Long = 30_000L) {
            val appCtx = context.applicationContext
            Handler(Looper.getMainLooper()).postDelayed({
                try {
                    val cm = appCtx.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                    cm?.setPrimaryClip(ClipData.newPlainText("", ""))
                } catch (_: Exception) {
                }
            }, delayMs)
        }
    }
}
