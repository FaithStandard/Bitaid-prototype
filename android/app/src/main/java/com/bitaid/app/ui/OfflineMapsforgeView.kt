package com.bitaid.app.ui

import android.app.Application
import android.graphics.Color as AndroidColor
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.viewinterop.AndroidView
import org.mapsforge.core.graphics.Canvas
import org.mapsforge.core.graphics.Style
import org.mapsforge.core.model.BoundingBox
import org.mapsforge.core.model.LatLong
import org.mapsforge.core.model.Point
import org.mapsforge.core.model.Rotation
import org.mapsforge.map.android.graphics.AndroidGraphicFactory
import org.mapsforge.map.android.util.AndroidUtil
import org.mapsforge.map.android.view.MapView
import org.mapsforge.map.datastore.MapDataStore
import org.mapsforge.map.datastore.MultiMapDataStore
import org.mapsforge.map.layer.Layer
import org.mapsforge.map.layer.overlay.Circle
import org.mapsforge.map.layer.overlay.FixedPixelCircle
import org.mapsforge.map.layer.overlay.Polygon
import org.mapsforge.map.layer.overlay.Polyline
import org.mapsforge.map.layer.renderer.TileRendererLayer
import org.mapsforge.map.reader.MapFile
import org.mapsforge.map.rendertheme.internal.MapsforgeThemes
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean

private val mapsforgeInit = AtomicBoolean(false)
private val boundsCache = ConcurrentHashMap<String, BoundingBox>()

/**
 * Checks whether `(lat, lon)` falls inside the installed Mapsforge `.map` file's bounding box.
 * Caches the `BoundingBox` per file path so we don't re-open the file on every recomposition.
 */
internal fun mapFileContains(mapFilePath: String, lat: Double, lon: Double): Boolean {
    if (!lat.isFinite() || !lon.isFinite()) return false
    val cached = boundsCache[mapFilePath]
    val bb = cached ?: runCatching {
        val f = File(mapFilePath)
        if (!f.isFile) return false
        val mf = MapFile(f)
        val box = mf.boundingBox()
        mf.close()
        if (box != null) boundsCache[mapFilePath] = box
        box
    }.getOrNull() ?: return false
    return bb.contains(LatLong(lat, lon))
}

internal fun mapFilesContain(mapFilePaths: List<String>, lat: Double, lon: Double): Boolean =
    mapFilePaths.any { mapFileContains(it, lat, lon) }

internal fun invalidateMapBoundsCache(mapFilePath: String? = null) {
    if (mapFilePath == null) boundsCache.clear() else boundsCache.remove(mapFilePath)
}

private fun openMapDataStore(mapFilePaths: List<String>): MapDataStore {
    val existing = mapFilePaths.map(::File).filter { it.isFile }
    if (existing.size <= 1) {
        return MapFile(existing.first())
    }
    val multi = MultiMapDataStore(MultiMapDataStore.DataPolicy.RETURN_ALL)
    existing.forEachIndexed { idx, file ->
        multi.addMapDataStore(MapFile(file), idx == 0, idx == 0)
    }
    return multi
}

/**
 * Night tint over the map tiles, in place of a flat black scrim (which washed the bright map into
 * greys and cut contrast). Same recipe FaithStandard built in Photoshop, fitted to his sample:
 *   1. dark blue #0A1455 at 20 % Color Burn (deepens mid-tones, keeps roads/water saturated)
 *   2. dark blue #0A1455 at 35 % Overlay   (lowers the bright floor, keeps contrast)
 *   3. Bitaid orange #F7931A at 15 % Color (a warm cast that ties the map to the UI)
 * Mapsforge draws layers into a software frame buffer, so these blend with the tiles below.
 * Android 8–9 have no Color Burn / Color blend: Multiply + Overlay approximate it there.
 */
private class MapTintLayer(private val strength: Float = 1f) : Layer() {
    private val burn = android.graphics.Paint()
    private val overlay = android.graphics.Paint()
    private val warm = android.graphics.Paint()

    init {
        fun a(x: Float) = (x * strength * 255f).toInt().coerceIn(0, 255)
        if (android.os.Build.VERSION.SDK_INT >= 29) {
            burn.color = AndroidColor.argb(a(0.20f), 0x0A, 0x14, 0x55)
            burn.blendMode = android.graphics.BlendMode.COLOR_BURN
            overlay.color = AndroidColor.argb(a(0.35f), 0x0A, 0x14, 0x55)
            overlay.blendMode = android.graphics.BlendMode.OVERLAY
            warm.color = AndroidColor.argb(a(0.15f), 0xF7, 0x93, 0x1A)
            warm.blendMode = android.graphics.BlendMode.COLOR
        } else {
            burn.color = AndroidColor.argb(a(0.30f), 0x2A, 0x34, 0x75)
            burn.xfermode = android.graphics.PorterDuffXfermode(android.graphics.PorterDuff.Mode.MULTIPLY)
            overlay.color = AndroidColor.argb(a(0.35f), 0x0A, 0x14, 0x55)
            overlay.xfermode = android.graphics.PorterDuffXfermode(android.graphics.PorterDuff.Mode.OVERLAY)
            warm.color = AndroidColor.TRANSPARENT
        }
    }

    override fun draw(
        boundingBox: BoundingBox,
        zoomLevel: Byte,
        canvas: Canvas,
        topLeftPoint: Point,
        rotation: Rotation,
    ) {
        val c = AndroidGraphicFactory.getCanvas(canvas)
        c.drawPaint(burn)
        c.drawPaint(overlay)
        if (warm.color != AndroidColor.TRANSPARENT) c.drawPaint(warm)
    }
}

/**
 * On-duty radar sweep drawn INSIDE the map, anchored to the responder's position and clipped to
 * the true-scale reach circle, so it stays on the location when the map is panned or zoomed.
 * A 2 px-dp green line moves top → bottom over 4 s, then a 1 s pause; a halo fades above it.
 */
private class ReachSweepLayer(
    private val center: LatLong,
    private val reachM: Long,
    private val density: Float,
) : Layer() {
    private val linePaint = android.graphics.Paint(android.graphics.Paint.ANTI_ALIAS_FLAG).apply {
        color = AndroidColor.rgb(0x18, 0xD6, 0x5A)
        style = android.graphics.Paint.Style.STROKE
        strokeWidth = 2f * density
    }
    private val haloPaint = android.graphics.Paint()
    private val clip = android.graphics.Path()
    private val t0 = android.os.SystemClock.uptimeMillis()

    override fun draw(
        boundingBox: BoundingBox,
        zoomLevel: Byte,
        canvas: Canvas,
        topLeftPoint: Point,
        rotation: Rotation,
    ) {
        val phase = ((android.os.SystemClock.uptimeMillis() - t0) % 5_000L).toFloat()
        if (phase >= 4_000f) return // pause between sweeps
        val mapSize = org.mapsforge.core.util.MercatorProjection.getMapSize(zoomLevel, displayModel.tileSize)
        val cx = (org.mapsforge.core.util.MercatorProjection.longitudeToPixelX(center.longitude, mapSize) - topLeftPoint.x).toFloat()
        val cy = (org.mapsforge.core.util.MercatorProjection.latitudeToPixelY(center.latitude, mapSize) - topLeftPoint.y).toFloat()
        val r = org.mapsforge.core.util.MercatorProjection.metersToPixels(reachM.toFloat(), center.latitude, mapSize).toFloat()
        if (r < 4f) return
        val lineY = cy - r + 2f * r * (phase / 4_000f)
        val haloTop = lineY - 0.5f * r // 25 % of the circle's height (2r)
        val c = AndroidGraphicFactory.getCanvas(canvas)
        c.save()
        clip.reset()
        clip.addCircle(cx, cy, r, android.graphics.Path.Direction.CW)
        c.clipPath(clip)
        haloPaint.shader = android.graphics.LinearGradient(
            0f, haloTop, 0f, lineY,
            AndroidColor.argb(0, 0x18, 0xD6, 0x5A),
            AndroidColor.argb(89, 0x18, 0xD6, 0x5A),
            android.graphics.Shader.TileMode.CLAMP,
        )
        c.drawRect(cx - r, haloTop, cx + r, lineY, haloPaint)
        c.drawLine(cx - r, lineY, cx + r, lineY, linePaint)
        c.restore()
    }
}

/**
 * 100% offline Mapsforge vector map view (`MapFile` -> `TileRendererLayer`) with:
 * - translucent `#19191C` scrim (40% alpha) over the map tiles in both light and dark themes,
 * - faint grey surrounding H3 context grid (same resolution) for orientation,
 * - bright orange subscribed H3 cells + bold home cell + true-scale dashed reach ring.
 * Zero network calls.
 */
@Composable
internal fun OfflineMapsforgeReachView(
    mapFilePaths: List<String>,
    centerLat: Double,
    centerLon: Double,
    reachM: Long,
    cells: List<H3CellPoly>,
    onDuty: Boolean,
    modifier: Modifier = Modifier,
    sweeping: Boolean = false,
) {
    val context = LocalContext.current
    if (mapsforgeInit.compareAndSet(false, true)) {
        AndroidGraphicFactory.createInstance(context.applicationContext as Application)
    }

    key(mapFilePaths) {
        var mapViewRef by remember { mutableStateOf<MapView?>(null) }
        // The current sweep layer (rebuilt with the overlays); the ticker below redraws it.
        val sweepRef = remember { arrayOfNulls<ReachSweepLayer>(1) }

        DisposableEffect(mapFilePaths) {
            onDispose {
                runCatching { mapViewRef?.destroyAll() }
                mapViewRef = null
            }
        }

        // ~25 fps ticker on the view's vsync: runs only while the map is attached and drawing
        // (no frames with the screen off or another tab shown), and only while a sweep exists.
        val animationsOff = remember(context) {
            runCatching {
                android.provider.Settings.Global.getFloat(
                    context.contentResolver,
                    android.provider.Settings.Global.ANIMATOR_DURATION_SCALE,
                    1f,
                ) == 0f
            }.getOrDefault(false)
        }
        DisposableEffect(mapViewRef, sweeping) {
            val mv = mapViewRef
            var alive = true
            val tick = object : Runnable {
                override fun run() {
                    if (!alive || mv == null) return
                    sweepRef[0]?.requestRedraw()
                    mv.postOnAnimationDelayed(this, 40L)
                }
            }
            if (sweeping && !animationsOff && mv != null) mv.postOnAnimation(tick)
            onDispose {
                alive = false
                mv?.removeCallbacks(tick)
            }
        }

        AndroidView(
            modifier = modifier,
            factory = { ctx ->
                MapView(ctx).apply {
                    isClickable = true
                    mapScaleBar.isVisible = false
                    setBuiltInZoomControls(false)
                    val tileCache = AndroidUtil.createTileCache(
                        ctx,
                        "bitaid_offline_tiles",
                        model.displayModel.tileSize,
                        1f,
                        model.frameBufferModel.overdrawFactor,
                    )
                    val mapDataStore = openMapDataStore(mapFilePaths)
                    val tileLayer = TileRendererLayer(
                        tileCache,
                        mapDataStore,
                        model.mapViewPosition,
                        AndroidGraphicFactory.INSTANCE,
                    ).apply {
                        setXmlRenderTheme(MapsforgeThemes.DEFAULT)
                    }
                    layerManager.layers.add(tileLayer)
                    // Index 1: night tint (blend modes, keeps colour and contrast; see MapTintLayer)
                    layerManager.layers.add(MapTintLayer())
                    mapViewRef = this
                }
            },
        update = { mv ->
            val center = LatLong(centerLat, centerLon)
            val zoom = pickZoomForReach(centerLat, reachM).toByte()
            mv.setCenter(center)
            mv.setZoomLevel(zoom)

            // Keep index 0 (TileRendererLayer) and index 1 (MapTintLayer); rebuild overlays cleanly.
            val layers = mv.layerManager.layers
            while (layers.size() > 2) {
                layers.remove(layers.size() - 1)
            }

            val gf = AndroidGraphicFactory.INSTANCE
            val contextStrokePaint = gf.createPaint().apply {
                color = AndroidColor.argb(85, 245, 244, 241)
                strokeWidth = 2f
                setStyle(Style.STROKE)
            }
            val ringFillPaint = gf.createPaint().apply {
                color = AndroidColor.argb(54, 247, 147, 26)
                setStyle(Style.FILL)
            }
            val ringStrokePaint = gf.createPaint().apply {
                color = AndroidColor.argb(215, 247, 147, 26)
                strokeWidth = 3.5f
                setStyle(Style.STROKE)
            }
            val homeFillPaint = gf.createPaint().apply {
                color = AndroidColor.argb(if (onDuty) 92 else 48, 247, 147, 26)
                setStyle(Style.FILL)
            }
            val homeStrokePaint = gf.createPaint().apply {
                color = AndroidColor.rgb(247, 147, 26)
                strokeWidth = 6f
                setStyle(Style.STROKE)
            }

            // 1. Faint grey surrounding context grid (no fill)
            for (cell in cells) {
                if (cell.isSubscribed || cell.boundary.size < 3) continue
                val poly = Polygon(null, contextStrokePaint, gf)
                cell.boundary.forEach { (la, lo) -> poly.latLongs.add(LatLong(la, lo)) }
                poly.latLongs.add(LatLong(cell.boundary.first().first, cell.boundary.first().second))
                layers.add(poly)
            }
            // 2. Subscribed outer cells (orange)
            for (cell in cells) {
                if (!cell.isSubscribed || cell.isHome || cell.boundary.size < 3) continue
                val poly = Polygon(ringFillPaint, ringStrokePaint, gf)
                cell.boundary.forEach { (la, lo) -> poly.latLongs.add(LatLong(la, lo)) }
                poly.latLongs.add(LatLong(cell.boundary.first().first, cell.boundary.first().second))
                layers.add(poly)
            }
            // 3. Home cell (bold orange)
            cells.firstOrNull { it.isHome }?.let { home ->
                if (home.boundary.size >= 3) {
                    val poly = Polygon(homeFillPaint, homeStrokePaint, gf)
                    home.boundary.forEach { (la, lo) -> poly.latLongs.add(LatLong(la, lo)) }
                    poly.latLongs.add(LatLong(home.boundary.first().first, home.boundary.first().second))
                    layers.add(poly)
                }
            }

            // 4. True-scale dashed reach ring (light ink over dark scrim)
            val reachStroke = gf.createPaint().apply {
                color = if (onDuty) AndroidColor.rgb(245, 244, 241) else AndroidColor.argb(190, 245, 244, 241)
                strokeWidth = 5f
                setDashPathEffect(floatArrayOf(16f, 14f))
                setStyle(Style.STROKE)
            }
            layers.add(Circle(center, reachM.toFloat(), null, reachStroke))

            // 4b. Radar sweep anchored to this position (on duty + connected only)
            sweepRef[0] = if (sweeping && !animationsOff) {
                ReachSweepLayer(center, reachM, mv.resources.displayMetrics.density).also { layers.add(it) }
            } else {
                null
            }

            // 5. Responder position dot
            val dotFill = gf.createPaint().apply {
                color = if (onDuty) AndroidColor.rgb(247, 147, 26) else AndroidColor.rgb(25, 25, 28)
                setStyle(Style.FILL)
            }
            val dotStroke = gf.createPaint().apply {
                color = AndroidColor.WHITE
                strokeWidth = 4f
                setStyle(Style.STROKE)
            }
            layers.add(FixedPixelCircle(center, 8f, dotFill, dotStroke))
            mv.layerManager.redrawLayers()
        },
        )
    }
}

/**
 * 100% offline Mapsforge En-route view centered on the caller's verified location, with the
 * responder's position and a straight connecting line between them.
 */
@Composable
internal fun OfflineMapsforgeEnRouteView(
    mapFilePaths: List<String>,
    callerLat: Double,
    callerLon: Double,
    responderPos: Pair<Double, Double>?,
    distanceM: Long?,
    modifier: Modifier = Modifier,
    otherSeats: List<Pair<Double, Double>> = emptyList(),
    userPanned: Boolean = false,
    onUserPan: () -> Unit = {},
) {
    val context = LocalContext.current
    if (mapsforgeInit.compareAndSet(false, true)) {
        AndroidGraphicFactory.createInstance(context.applicationContext as Application)
    }

    key(mapFilePaths) {
        var mapViewRef by remember { mutableStateOf<MapView?>(null) }

        DisposableEffect(mapFilePaths) {
            onDispose {
                runCatching { mapViewRef?.destroyAll() }
                mapViewRef = null
            }
        }

        AndroidView(
            modifier = modifier,
            factory = { ctx ->
                MapView(ctx).apply {
                    isClickable = true
                    mapScaleBar.isVisible = false
                    setBuiltInZoomControls(false)
                    val tileCache = AndroidUtil.createTileCache(
                        ctx,
                        "bitaid_enroute_tiles",
                        model.displayModel.tileSize,
                        1f,
                        model.frameBufferModel.overdrawFactor,
                    )
                    val mapDataStore = openMapDataStore(mapFilePaths)
                    val tileLayer = TileRendererLayer(
                        tileCache,
                        mapDataStore,
                        model.mapViewPosition,
                        AndroidGraphicFactory.INSTANCE,
                    ).apply {
                        setXmlRenderTheme(MapsforgeThemes.DEFAULT)
                    }
                    layerManager.layers.add(tileLayer)
                    layerManager.layers.add(MapTintLayer())
                    setOnTouchListener { _, ev ->
                        if (ev.actionMasked == android.view.MotionEvent.ACTION_MOVE) {
                            onUserPan()
                        }
                        false
                    }
                    mapViewRef = this
                }
            },
        update = { mv ->
            val callerPt = LatLong(callerLat, callerLon)
            if (!userPanned) {
                val centerPt = if (responderPos != null) {
                    LatLong((callerLat + responderPos.first) / 2.0, (callerLon + responderPos.second) / 2.0)
                } else {
                    callerPt
                }
                // Fit both points: centred on the midpoint, each point is half the distance away, so
                // a radius of ~0.6 × distance keeps both in view with a margin (the whole distance as
                // the radius zoomed out ~2 levels too far). Close in: 150 m minimum radius.
                val spanM = ((distanceM ?: 1000L) * 6L / 10L).coerceIn(150L, 30_000L)
                mv.setCenter(centerPt)
                mv.setZoomLevel(pickZoomForReach(centerPt.latitude, spanM).toByte())
            }

            val layers = mv.layerManager.layers
            while (layers.size() > 2) {
                layers.remove(layers.size() - 1)
            }
            val gf = AndroidGraphicFactory.INSTANCE

            if (responderPos != null) {
                val respPt = LatLong(responderPos.first, responderPos.second)
                val linePaint = gf.createPaint().apply {
                    color = AndroidColor.rgb(247, 147, 26)
                    strokeWidth = 6f
                    setDashPathEffect(floatArrayOf(18f, 12f))
                    setStyle(Style.STROKE)
                }
                val line = Polyline(linePaint, gf)
                line.latLongs.add(respPt)
                line.latLongs.add(callerPt)
                layers.add(line)

                val respFill = gf.createPaint().apply {
                    color = AndroidColor.rgb(46, 125, 50)
                    setStyle(Style.FILL)
                }
                val respStroke = gf.createPaint().apply {
                    color = AndroidColor.WHITE
                    strokeWidth = 4f
                    setStyle(Style.STROKE)
                }
                layers.add(FixedPixelCircle(respPt, 9f, respFill, respStroke))
            }

            if (otherSeats.isNotEmpty()) {
                val peerFill = gf.createPaint().apply {
                    color = AndroidColor.rgb(33, 150, 243)
                    setStyle(Style.FILL)
                }
                val peerStroke = gf.createPaint().apply {
                    color = AndroidColor.WHITE
                    strokeWidth = 3f
                    setStyle(Style.STROKE)
                }
                otherSeats.forEach { (la, lo) ->
                    layers.add(FixedPixelCircle(LatLong(la, lo), 7f, peerFill, peerStroke))
                }
            }

            // Caller verified beacon
            val callerHalo = gf.createPaint().apply {
                color = AndroidColor.argb(72, 247, 147, 26)
                setStyle(Style.FILL)
            }
            val callerFill = gf.createPaint().apply {
                color = AndroidColor.rgb(247, 147, 26)
                setStyle(Style.FILL)
            }
            val callerStroke = gf.createPaint().apply {
                color = AndroidColor.WHITE
                strokeWidth = 5f
                setStyle(Style.STROKE)
            }
            layers.add(FixedPixelCircle(callerPt, 18f, callerHalo, null))
            layers.add(FixedPixelCircle(callerPt, 10f, callerFill, callerStroke))
            mv.layerManager.redrawLayers()
        },
        )
    }
}
