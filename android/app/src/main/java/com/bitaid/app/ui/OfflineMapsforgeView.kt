package com.bitaid.app.ui

import android.app.Application
import android.graphics.Color as AndroidColor
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.viewinterop.AndroidView
import org.mapsforge.core.graphics.Style
import org.mapsforge.core.model.LatLong
import org.mapsforge.map.android.graphics.AndroidGraphicFactory
import org.mapsforge.map.android.util.AndroidUtil
import org.mapsforge.map.android.view.MapView
import org.mapsforge.map.layer.overlay.Circle
import org.mapsforge.map.layer.overlay.FixedPixelCircle
import org.mapsforge.map.layer.overlay.Polygon
import org.mapsforge.map.layer.renderer.TileRendererLayer
import org.mapsforge.map.reader.MapFile
import org.mapsforge.map.rendertheme.internal.MapsforgeThemes
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean

private val mapsforgeInit = AtomicBoolean(false)

/**
 * 100% offline Mapsforge vector map view (`MapFile` -> `TileRendererLayer`) with native
 * H3 cell `Polygon` overlays and a true-scale `Circle` reach ring. Zero network calls.
 */
@Composable
internal fun OfflineMapsforgeReachView(
    mapFilePath: String,
    centerLat: Double,
    centerLon: Double,
    reachM: Long,
    cells: List<H3CellPoly>,
    onDuty: Boolean,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    if (mapsforgeInit.compareAndSet(false, true)) {
        AndroidGraphicFactory.createInstance(context.applicationContext as Application)
    }

    var mapViewRef by remember { mutableStateOf<MapView?>(null) }

    DisposableEffect(mapFilePath) {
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
                    "bitaid_offline_tiles",
                    model.displayModel.tileSize,
                    1f,
                    model.frameBufferModel.overdrawFactor,
                )
                val mapFile = MapFile(File(mapFilePath))
                val tileLayer = TileRendererLayer(
                    tileCache,
                    mapFile,
                    model.mapViewPosition,
                    AndroidGraphicFactory.INSTANCE,
                ).apply {
                    setXmlRenderTheme(MapsforgeThemes.DEFAULT)
                }
                layerManager.layers.add(tileLayer)
                mapViewRef = this
            }
        },
        update = { mv ->
            val center = LatLong(centerLat, centerLon)
            val zoom = pickZoomForReach(centerLat, reachM).toByte()
            mv.setCenter(center)
            mv.setZoomLevel(zoom)

            // Keep index 0 (TileRendererLayer), rebuild lightweight H3 + reach overlays cleanly.
            val layers = mv.layerManager.layers
            while (layers.size() > 1) {
                layers.remove(layers.size() - 1)
            }

            val gf = AndroidGraphicFactory.INSTANCE
            val ringFillPaint = gf.createPaint().apply {
                color = AndroidColor.argb(26, 247, 147, 26)
                setStyle(Style.FILL)
            }
            val ringStrokePaint = gf.createPaint().apply {
                color = AndroidColor.argb(140, 247, 147, 26)
                strokeWidth = 3f
                setStyle(Style.STROKE)
            }
            val homeFillPaint = gf.createPaint().apply {
                color = AndroidColor.argb(if (onDuty) 64 else 32, 247, 147, 26)
                setStyle(Style.FILL)
            }
            val homeStrokePaint = gf.createPaint().apply {
                color = AndroidColor.rgb(247, 147, 26)
                strokeWidth = 5f
                setStyle(Style.STROKE)
            }

            for (cell in cells) {
                if (cell.boundary.size < 3) continue
                val poly = Polygon(
                    if (cell.isHome) homeFillPaint else ringFillPaint,
                    if (cell.isHome) homeStrokePaint else ringStrokePaint,
                    gf,
                )
                cell.boundary.forEach { (la, lo) -> poly.latLongs.add(LatLong(la, lo)) }
                poly.latLongs.add(LatLong(cell.boundary.first().first, cell.boundary.first().second))
                layers.add(poly)
            }

            val reachStroke = gf.createPaint().apply {
                color = if (onDuty) AndroidColor.rgb(25, 25, 28) else AndroidColor.rgb(92, 90, 85)
                strokeWidth = 5f
                setDashPathEffect(floatArrayOf(16f, 14f))
                setStyle(Style.STROKE)
            }
            layers.add(Circle(center, reachM.toFloat(), null, reachStroke))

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
