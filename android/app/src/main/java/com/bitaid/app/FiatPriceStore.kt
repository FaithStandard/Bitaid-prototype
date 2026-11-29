package com.bitaid.app

import android.content.Context
import org.json.JSONObject
import java.io.File
import java.text.NumberFormat
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.roundToLong
import kotlin.random.Random

/**
 * Display-only BTC/fiat quote fetched over Tor (`mempool.space` onion + Kraken).
 * Never decides money, signing, the gate, or auto-accept minimums.
 */
data class FiatQuote(
    val currency: String,
    val pricePerBtc: Double,
    val mempoolPrice: Double?,
    val krakenPrice: Double?,
    val unsure: Boolean,
    val fetchedAtMs: Long,
) {
    fun isStale(nowMs: Long = System.currentTimeMillis()): Boolean =
        (nowMs - fetchedAtMs) > STALE_MS

    fun ageLabel(nowMs: Long = System.currentTimeMillis()): String {
        val mins = ((nowMs - fetchedAtMs).coerceAtLeast(0L)) / 60_000L
        return when {
            mins < 60L -> "${mins}m ago"
            else -> "${mins / 60L}h ago"
        }
    }

    fun timeLabel(): String {
        val fmt = SimpleDateFormat("HH:mm", Locale.getDefault())
        return fmt.format(Date(fetchedAtMs))
    }

    fun fiatToSats(fiatAmount: Double): Long? {
        if (!fiatAmount.isFinite() || fiatAmount < 0.0 || !pricePerBtc.isFinite() || pricePerBtc <= 0.0) {
            return null
        }
        return ((fiatAmount / pricePerBtc) * 100_000_000.0).roundToLong().coerceAtLeast(0L)
    }

    fun formatApprox(sats: Long, nowMs: Long = System.currentTimeMillis()): FiatDisplay? {
        if (sats < 0L || !pricePerBtc.isFinite() || pricePerBtc <= 0.0) return null
        val stale = isStale(nowMs)
        val suffix = if (stale) " (${ageLabel(nowMs)})" else ""
        val core = if (unsure && mempoolPrice != null && krakenPrice != null) {
            val lo = minOf(mempoolPrice, krakenPrice)
            val hi = maxOf(mempoolPrice, krakenPrice)
            val a = formatMoney(sats * lo / 100_000_000.0, currency)
            val b = formatMoney(sats * hi / 100_000_000.0, currency)
            "≈ $a / $b (unsure)"
        } else {
            val amt = formatMoney(sats * pricePerBtc / 100_000_000.0, currency)
            "≈ $amt"
        }
        return FiatDisplay(text = "$core$suffix", stale = stale, unsure = unsure)
    }

    companion object {
        const val STALE_MS = 30L * 60L * 1000L
        val SUPPORTED_CURRENCIES = listOf("USD", "EUR", "GBP", "CAD", "CHF", "AUD", "JPY")

        fun symbol(currency: String): String = when (currency.uppercase(Locale.US)) {
            "EUR" -> "€"
            "GBP" -> "£"
            "JPY" -> "¥"
            "CHF" -> "CHF "
            "CAD" -> "CA$"
            "AUD" -> "A$"
            else -> "$"
        }

        fun formatMoney(amount: Double, currency: String): String {
            val sym = symbol(currency)
            if (currency.equals("JPY", ignoreCase = true) || amount >= 100.0) {
                val nf = NumberFormat.getIntegerInstance(Locale.US)
                return "$sym${nf.format(amount.roundToLong())}"
            }
            val nf = NumberFormat.getNumberInstance(Locale.US).apply {
                minimumFractionDigits = 2
                maximumFractionDigits = 2
            }
            return "$sym${nf.format(amount)}"
        }
    }
}

data class FiatDisplay(
    val text: String,
    val stale: Boolean,
    val unsure: Boolean,
)

/**
 * Foreground-only, Tor-only price cache with >=10 min + random jitter cooldown.
 * Never fetches in the background and never fetches during an emergency.
 */
object FiatPriceStore {
    private const val PREFS = "bitaid_fiat_cache"
    private const val MIN_COOLDOWN_MS = 10L * 60L * 1000L
    private const val MAX_JITTER_MS = 3L * 60L * 1000L

    private val executor = Executors.newSingleThreadExecutor()
    private val fetching = AtomicBoolean(false)

    @Volatile
    private var nextAllowedFetchAtMs: Long = 0L

    fun loadCached(context: Context, expectedCurrency: String): FiatQuote? {
        val p = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        val cur = p.getString("currency", "").orEmpty()
        if (!cur.equals(expectedCurrency, ignoreCase = true)) return null
        val price = java.lang.Double.longBitsToDouble(p.getLong("price_bits", 0L))
        val fetchedAt = p.getLong("fetched_at_ms", 0L)
        if (!price.isFinite() || price <= 0.0 || fetchedAt <= 0L) return null
        val mempool = if (p.getBoolean("has_mempool", false)) {
            java.lang.Double.longBitsToDouble(p.getLong("mempool_bits", 0L))
        } else {
            null
        }
        val kraken = if (p.getBoolean("has_kraken", false)) {
            java.lang.Double.longBitsToDouble(p.getLong("kraken_bits", 0L))
        } else {
            null
        }
        val unsure = p.getBoolean("unsure", false)
        return FiatQuote(
            currency = cur.uppercase(Locale.US),
            pricePerBtc = price,
            mempoolPrice = mempool,
            krakenPrice = kraken,
            unsure = unsure,
            fetchedAtMs = fetchedAt,
        )
    }

    private fun saveCached(context: Context, quote: FiatQuote) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
            .putString("currency", quote.currency)
            .putLong("price_bits", java.lang.Double.doubleToRawLongBits(quote.pricePerBtc))
            .putBoolean("has_mempool", quote.mempoolPrice != null)
            .putLong("mempool_bits", java.lang.Double.doubleToRawLongBits(quote.mempoolPrice ?: 0.0))
            .putBoolean("has_kraken", quote.krakenPrice != null)
            .putLong("kraken_bits", java.lang.Double.doubleToRawLongBits(quote.krakenPrice ?: 0.0))
            .putBoolean("unsure", quote.unsure)
            .putLong("fetched_at_ms", quote.fetchedAtMs)
            .apply()
    }

    fun clearForCurrencyChange(context: Context) {
        nextAllowedFetchAtMs = 0L
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().clear().apply()
        BitaidState.update { it.copy(fiatQuote = null) }
    }

    fun maybeRefreshForeground(
        context: Context,
        currency: String,
        inEmergency: Boolean,
        force: Boolean = false,
    ) {
        if (inEmergency) return
        val now = System.currentTimeMillis()
        if (!force && now < nextAllowedFetchAtMs) return
        if (!fetching.compareAndSet(false, true)) return

        val appCtx = context.applicationContext
        val cur = currency.trim().uppercase(Locale.US).ifEmpty { "USD" }
        executor.execute {
            try {
                // Schedule next allowed attempt with 10 min + random 0..3 min jitter
                // so fetch timing cannot fingerprint the phone.
                val jitter = Random.nextLong(0L, MAX_JITTER_MS + 1L)
                nextAllowedFetchAtMs = System.currentTimeMillis() + MIN_COOLDOWN_MS + jitter

                var raw = NativeBridge.fetchFiatPrices(cur)
                if (raw.contains("tor_not_running")) {
                    val stateDir = File(appCtx.noBackupFilesDir, "arti/state").absolutePath
                    val cacheDir = File(appCtx.cacheDir, "arti/cache").absolutePath
                    val err = NativeBridge.startTor(stateDir, cacheDir)
                    if (err.isEmpty()) {
                        NativeBridge.setTorDormant(false)
                        raw = NativeBridge.fetchFiatPrices(cur)
                    }
                }
                val obj = runCatching { JSONObject(raw) }.getOrNull() ?: return@execute
                if (!obj.has("price") || obj.isNull("price")) return@execute
                val price = obj.optDouble("price", Double.NaN)
                if (!price.isFinite() || price <= 0.0) return@execute
                val mempool = if (obj.has("mempool") && !obj.isNull("mempool")) {
                    obj.optDouble("mempool", Double.NaN).takeIf { it.isFinite() && it > 0.0 }
                } else {
                    null
                }
                val kraken = if (obj.has("kraken") && !obj.isNull("kraken")) {
                    obj.optDouble("kraken", Double.NaN).takeIf { it.isFinite() && it > 0.0 }
                } else {
                    null
                }
                val unsure = obj.optBoolean("unsure", false)
                val quote = FiatQuote(
                    currency = obj.optString("currency", cur).uppercase(Locale.US),
                    pricePerBtc = price,
                    mempoolPrice = mempool,
                    krakenPrice = kraken,
                    unsure = unsure,
                    fetchedAtMs = System.currentTimeMillis(),
                )
                saveCached(appCtx, quote)
                BitaidState.update { it.copy(fiatQuote = quote) }
            } catch (_: Exception) {
                // Silent failure: keep cached quote or show nothing; never disrupt UI.
            } finally {
                fetching.set(false)
            }
        }
    }
}
