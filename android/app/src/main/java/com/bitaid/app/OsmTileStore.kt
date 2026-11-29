package com.bitaid.app

import android.content.Context
import android.graphics.BitmapFactory
import android.util.LruCache
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import java.io.File
import java.util.Collections
import java.util.concurrent.Executors

/**
 * Tor-only OpenStreetMap raster tile cache (`cacheDir/osm_tiles/{z}_{x}_{y}.png`).
 * Fetches tiles exclusively through Rust's `NativeBridge.fetchOsmTile` over Arti SOCKS (`q-tile`),
 * never directly over clearnet, and never during an active emergency.
 */
object OsmTileStore {
    private const val TILE_TTL_MS = 30L * 24L * 60L * 60L * 1000L
    private val memCache = LruCache<String, ImageBitmap>(64)
    private val inFlight = Collections.synchronizedSet(HashSet<String>())
    private val executor = Executors.newFixedThreadPool(2)

    private fun key(z: Int, x: Int, y: Int): String = "${z}_${x}_${y}"

    private fun tileFile(context: Context, z: Int, x: Int, y: Int): File {
        val dir = File(context.cacheDir, "osm_tiles")
        if (!dir.exists()) dir.mkdirs()
        return File(dir, "${z}_${x}_${y}.png")
    }

    fun getCached(context: Context, z: Int, x: Int, y: Int): ImageBitmap? {
        val k = key(z, x, y)
        memCache.get(k)?.let { return it }
        val f = tileFile(context, z, x, y)
        if (!f.isFile) return null
        if (System.currentTimeMillis() - f.lastModified() > TILE_TTL_MS) {
            return null
        }
        val bmp = runCatching { BitmapFactory.decodeFile(f.absolutePath) }.getOrNull() ?: return null
        val img = bmp.asImageBitmap()
        memCache.put(k, img)
        return img
    }

    fun ensureTiles(
        context: Context,
        z: Int,
        tiles: List<Pair<Int, Int>>,
        inEmergency: Boolean,
        onTileLoaded: () -> Unit,
    ) {
        if (inEmergency) return
        val appCtx = context.applicationContext
        val maxCoord = (1 shl z)
        for ((tx, ty) in tiles) {
            if (tx < 0 || ty < 0 || tx >= maxCoord || ty >= maxCoord) continue
            if (getCached(appCtx, z, tx, ty) != null) continue
            val k = key(z, tx, ty)
            if (!inFlight.add(k)) continue
            executor.execute {
                try {
                    var bytes = NativeBridge.fetchOsmTile(z, tx, ty)
                    if (bytes == null) {
                        val stateDir = File(appCtx.noBackupFilesDir, "arti/state").absolutePath
                        val cacheDir = File(appCtx.cacheDir, "arti/cache").absolutePath
                        val err = NativeBridge.startTor(stateDir, cacheDir)
                        if (err.isEmpty()) {
                            NativeBridge.setTorDormant(false)
                            bytes = NativeBridge.fetchOsmTile(z, tx, ty)
                        }
                    }
                    if (bytes != null && bytes.size >= 8) {
                        val bmp = BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
                        if (bmp != null) {
                            runCatching { tileFile(appCtx, z, tx, ty).writeBytes(bytes) }
                            memCache.put(k, bmp.asImageBitmap())
                            onTileLoaded()
                        }
                    }
                } catch (_: Exception) {
                } finally {
                    inFlight.remove(k)
                }
            }
        }
    }
}
