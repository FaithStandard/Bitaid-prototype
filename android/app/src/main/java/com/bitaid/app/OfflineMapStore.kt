package com.bitaid.app

import android.content.Context
import java.io.File
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

data class OfflineRegion(
    val id: String,
    val name: String,
    val approxMb: Int,
    val defaultUrl: String,
    val sha256: String,
    val minLat: Double,
    val maxLat: Double,
    val minLon: Double,
    val maxLon: Double,
)

data class InstalledOfflineMap(
    val id: String,
    val name: String,
    val path: String,
)

data class OfflineMapState(
    val downloadingRegionId: String? = null,
    val downloadedBytes: Long = 0L,
    val totalBytes: Long = 0L,
    val error: String? = null,
    val installedMaps: List<InstalledOfflineMap> = emptyList(),
) {
    val installedMapPaths: List<String>
        get() = installedMaps.map { it.path }

    val installedMapPath: String?
        get() = installedMaps.firstOrNull()?.path

    val installedRegionName: String?
        get() = installedMaps.takeIf { it.isNotEmpty() }?.joinToString(" + ") { it.name }
}

/**
 * Manages offline regional Mapsforge `.map` extracts downloaded once over Tor (`q-map` circuit),
 * verified against SHA-256 + Mapsforge magic header, and rendered 100% offline afterwards.
 */
object OfflineMapStore {
    val REGIONS = listOf(
        // Central America
        OfflineRegion("el-salvador", "El Salvador", 52, "https://download.mapsforge.org/maps/v5/central-america/el-salvador.map", "", 13.0, 14.5, -90.2, -87.6),
        OfflineRegion("guatemala", "Guatemala", 95, "https://download.mapsforge.org/maps/v5/central-america/guatemala.map", "", 13.7, 17.9, -92.3, -88.2),
        OfflineRegion("honduras", "Honduras", 70, "https://download.mapsforge.org/maps/v5/central-america/honduras.map", "", 12.9, 16.6, -89.4, -83.1),
        OfflineRegion("costa-rica", "Costa Rica", 65, "https://download.mapsforge.org/maps/v5/central-america/costa-rica.map", "", 8.0, 11.3, -86.0, -82.5),
        OfflineRegion("panama", "Panama", 55, "https://download.mapsforge.org/maps/v5/central-america/panama.map", "", 7.1, 9.7, -83.1, -77.1),
        OfflineRegion("central-america", "Central America", 195, "https://download.mapsforge.org/maps/v5/central-america.map", "", 7.0, 18.6, -92.3, -77.1),
        // Europe (country / sub-region files)
        // Spain: one file per autonomous community (download.mapsforge.org/maps/v5/europe/spain/), sizes as
        // listed there on 2026-12-01; bounds are generous boxes for picking the region, the file's own
        // bounds are read once installed
        OfflineRegion("spain-andalucia", "Spain (Andalucía)", 172, "https://download.mapsforge.org/maps/v5/europe/spain/andalucia.map", "", 35.9, 38.8, -7.6, -1.6),
        OfflineRegion("spain-aragon", "Spain (Aragón)", 81, "https://download.mapsforge.org/maps/v5/europe/spain/aragon.map", "", 39.8, 42.95, -2.2, 0.8),
        OfflineRegion("spain-asturias", "Spain (Asturias)", 26, "https://download.mapsforge.org/maps/v5/europe/spain/asturias.map", "", 42.85, 43.7, -7.2, -4.5),
        OfflineRegion("spain-cantabria", "Spain (Cantabria)", 25, "https://download.mapsforge.org/maps/v5/europe/spain/cantabria.map", "", 42.75, 43.55, -4.9, -3.1),
        OfflineRegion("spain-castilla-la-mancha", "Spain (Castilla-La Mancha)", 88, "https://download.mapsforge.org/maps/v5/europe/spain/castilla-la-mancha.map", "", 38.0, 41.35, -5.45, -0.9),
        OfflineRegion("spain-castilla-y-leon", "Spain (Castilla y León)", 149, "https://download.mapsforge.org/maps/v5/europe/spain/castilla-y-leon.map", "", 40.05, 43.3, -7.1, -1.75),
        OfflineRegion("spain-cataluna", "Spain (Catalunya)", 203, "https://download.mapsforge.org/maps/v5/europe/spain/cataluna.map", "", 40.5, 42.9, 0.15, 3.35),
        OfflineRegion("spain-ceuta", "Spain (Ceuta)", 1, "https://download.mapsforge.org/maps/v5/europe/spain/ceuta.map", "", 35.85, 35.93, -5.4, -5.26),
        OfflineRegion("spain-extremadura", "Spain (Extremadura)", 33, "https://download.mapsforge.org/maps/v5/europe/spain/extremadura.map", "", 37.9, 40.5, -7.6, -4.6),
        OfflineRegion("spain-galicia", "Spain (Galicia)", 83, "https://download.mapsforge.org/maps/v5/europe/spain/galicia.map", "", 41.8, 43.8, -9.35, -6.7),
        OfflineRegion("spain-islas-baleares", "Spain (Illes Balears)", 38, "https://download.mapsforge.org/maps/v5/europe/spain/islas-baleares.map", "", 38.6, 40.15, 1.15, 4.35),
        OfflineRegion("spain-la-rioja", "Spain (La Rioja)", 13, "https://download.mapsforge.org/maps/v5/europe/spain/la-rioja.map", "", 41.9, 42.65, -3.15, -1.65),
        OfflineRegion("spain-madrid", "Spain (Comunidad de Madrid)", 62, "https://download.mapsforge.org/maps/v5/europe/spain/madrid.map", "", 39.85, 41.2, -4.6, -3.05),
        OfflineRegion("spain-melilla", "Spain (Melilla)", 1, "https://download.mapsforge.org/maps/v5/europe/spain/melilla.map", "", 35.26, 35.33, -2.98, -2.92),
        OfflineRegion("spain-murcia", "Spain (Región de Murcia)", 27, "https://download.mapsforge.org/maps/v5/europe/spain/murcia.map", "", 37.35, 38.8, -2.35, -0.6),
        OfflineRegion("spain-navarra", "Spain (Navarra)", 30, "https://download.mapsforge.org/maps/v5/europe/spain/navarra.map", "", 41.9, 43.35, -2.5, -0.7),
        OfflineRegion("spain-pais-vasco", "Spain (País Vasco)", 53, "https://download.mapsforge.org/maps/v5/europe/spain/pais-vasco.map", "", 42.45, 43.5, -3.5, -1.7),
        OfflineRegion("spain-valencia", "Spain (Comunitat Valenciana)", 111, "https://download.mapsforge.org/maps/v5/europe/spain/valencia.map", "", 37.8, 40.8, -1.55, 0.7),
        OfflineRegion("spain-canarias", "Spain (Canarias)", 49, "https://download.mapsforge.org/maps/v5/africa/canary-islands.map", "", 27.6, 29.5, -18.2, -13.3),
        OfflineRegion("spain", "Spain (all of it)", 1100, "https://download.mapsforge.org/maps/v5/europe/spain.map", "", 35.9, 43.9, -9.4, 4.4),
        OfflineRegion("france-ile-de-france", "France (Ile-de-France)", 120, "https://download.mapsforge.org/maps/v5/europe/france/ile-de-france.map", "", 48.1, 49.3, 1.4, 3.6),
        OfflineRegion("switzerland", "Switzerland", 210, "https://download.mapsforge.org/maps/v5/europe/switzerland.map", "", 45.8, 47.9, 5.9, 10.6),
        OfflineRegion("belgium", "Belgium", 180, "https://download.mapsforge.org/maps/v5/europe/belgium.map", "", 49.4, 51.6, 2.5, 6.5),
        OfflineRegion("netherlands", "Netherlands", 290, "https://download.mapsforge.org/maps/v5/europe/netherlands.map", "", 50.7, 53.6, 3.3, 7.3),
        OfflineRegion("germany-berlin", "Germany (Berlin)", 45, "https://download.mapsforge.org/maps/v5/europe/germany/berlin.map", "", 52.30, 52.70, 13.05, 13.80),
        OfflineRegion("italy-centro", "Italy (Centro)", 190, "https://download.mapsforge.org/maps/v5/europe/italy/centro.map", "", 41.2, 44.5, 9.6, 14.0),
        OfflineRegion("great-britain-england-london", "UK (Greater London)", 65, "https://download.mapsforge.org/maps/v5/europe/great-britain/england/greater-london.map", "", 51.28, 51.70, -0.52, 0.34),
        // Americas
        OfflineRegion("mexico", "Mexico", 420, "https://download.mapsforge.org/maps/v5/north-america/mexico.map", "", 14.5, 32.8, -118.5, -86.6),
        OfflineRegion("us-california", "USA (California)", 380, "https://download.mapsforge.org/maps/v5/north-america/us/california.map", "", 32.5, 42.1, -124.5, -114.1),
        OfflineRegion("us-texas", "USA (Texas)", 350, "https://download.mapsforge.org/maps/v5/north-america/us/texas.map", "", 25.8, 36.6, -106.7, -93.5),
        OfflineRegion("us-new-york", "USA (New York)", 190, "https://download.mapsforge.org/maps/v5/north-america/us/new-york.map", "", 40.4, 45.1, -79.8, -71.8),
        OfflineRegion("us-florida", "USA (Florida)", 195, "https://download.mapsforge.org/maps/v5/north-america/us/florida.map", "", 24.4, 31.1, -87.7, -79.9),
        OfflineRegion("colombia", "Colombia", 220, "https://download.mapsforge.org/maps/v5/south-america/colombia.map", "", -4.3, 12.6, -79.1, -66.8),
        OfflineRegion("argentina", "Argentina", 310, "https://download.mapsforge.org/maps/v5/south-america/argentina.map", "", -55.2, -21.7, -73.6, -53.5),
    )

    private val executor = Executors.newSingleThreadExecutor()
    private val busy = AtomicBoolean(false)

    private val UMBRELLA_IDS = setOf("spain", "central-america")

    /**
     * Returns all offline regions matching `(lat, lon)` (including neighbouring sub-regions within
     * `borderMarginDeg` so border areas like La Ribera / Navarra + La Rioja are both offered),
     * ordered with exact-box matches first and then by distance to each region's center (never by
     * smallest file size, which previously made 13 MB La Rioja beat 30 MB Navarra across their
     * overlap box). Umbrella country/continent files are excluded whenever sub-regions match.
     */
    fun regionsForPosition(
        lat: Double,
        lon: Double,
        borderMarginDeg: Double = 0.15,
    ): List<OfflineRegion> {
        if (!lat.isFinite() || !lon.isFinite()) return emptyList()
        val exact = REGIONS.filter { lat in it.minLat..it.maxLat && lon in it.minLon..it.maxLon }
        val nearby = REGIONS.filter { r ->
            lat in (r.minLat - borderMarginDeg)..(r.maxLat + borderMarginDeg) &&
                lon in (r.minLon - borderMarginDeg)..(r.maxLon + borderMarginDeg)
        }
        val combined = (exact + nearby).distinctBy { it.id }
        val subRegions = combined.filterNot { it.id in UMBRELLA_IDS }
        val candidates = if (subRegions.isNotEmpty()) subRegions else combined
        val exactIds = exact.mapTo(HashSet()) { it.id }
        return candidates.sortedWith(
            compareBy<OfflineRegion>(
                { if (it.id in exactIds) 0 else 1 },
                { r ->
                    val cLat = (r.minLat + r.maxLat) / 2.0
                    val cLon = (r.minLon + r.maxLon) / 2.0
                    val dLat = lat - cLat
                    val dLon = lon - cLon
                    dLat * dLat + dLon * dLon
                },
            ),
        )
    }

    fun regionForPosition(lat: Double, lon: Double): OfflineRegion? =
        regionsForPosition(lat, lon).firstOrNull()

    private fun mapDir(context: Context): File = File(context.filesDir, "offline_maps")

    fun refreshInstalled(context: Context) {
        val dir = mapDir(context)
        val installed = dir.listFiles()
            ?.filter { f -> f.isFile && f.name.endsWith(".map") && f.length() > 20L }
            ?.sortedBy { it.name }
            ?.map { f ->
                val id = f.name.removeSuffix(".map")
                val name = REGIONS.firstOrNull { it.id == id }?.name ?: id
                InstalledOfflineMap(id = id, name = name, path = f.absolutePath)
            }
            .orEmpty()
        BitaidState.update { cur ->
            cur.copy(
                offlineMap = cur.offlineMap.copy(
                    installedMaps = installed,
                ),
            )
        }
    }

    fun deleteInstalled(context: Context, regionId: String? = null) {
        val dir = mapDir(context)
        if (regionId != null) {
            val mapFile = File(dir, "$regionId.map")
            val partFile = File(dir, "$regionId.map.part")
            val path = mapFile.absolutePath
            mapFile.delete()
            partFile.delete()
            com.bitaid.app.ui.invalidateMapBoundsCache(path)
        } else {
            dir.listFiles()?.forEach { f ->
                if (f.name.endsWith(".map") || f.name.endsWith(".map.part")) {
                    f.delete()
                }
            }
            com.bitaid.app.ui.invalidateMapBoundsCache()
        }
        refreshInstalled(context)
    }

    fun startDownload(
        context: Context,
        regionId: String,
        regionName: String,
        url: String,
        expectedSha256: String,
    ) {
        if (!busy.compareAndSet(false, true)) return
        val appCtx = context.applicationContext
        val destFile = File(mapDir(appCtx), "$regionId.map")
        BitaidState.update { cur ->
            cur.copy(
                offlineMap = cur.offlineMap.copy(
                    downloadingRegionId = regionId,
                    downloadedBytes = 0L,
                    totalBytes = 0L,
                    error = null,
                ),
            )
        }
        executor.execute {
            try {
                var err = NativeBridge.downloadOfflineMap(
                    url.trim(),
                    destFile.absolutePath,
                    expectedSha256.trim(),
                    object : MapDownloadCallback {
                        override fun onProgress(downloadedBytes: Long, totalBytes: Long) {
                            BitaidState.update { cur ->
                                cur.copy(
                                    offlineMap = cur.offlineMap.copy(
                                        downloadedBytes = downloadedBytes,
                                        totalBytes = totalBytes,
                                    ),
                                )
                            }
                        }
                    },
                )
                if (err == "tor_not_running") {
                    val stateDir = File(appCtx.noBackupFilesDir, "arti/state").absolutePath
                    val cacheDir = File(appCtx.cacheDir, "arti/cache").absolutePath
                    val torErr = NativeBridge.startTor(stateDir, cacheDir)
                    if (torErr.isEmpty()) {
                        NativeBridge.setTorDormant(false)
                        err = NativeBridge.downloadOfflineMap(
                            url.trim(),
                            destFile.absolutePath,
                            expectedSha256.trim(),
                            object : MapDownloadCallback {
                                override fun onProgress(downloadedBytes: Long, totalBytes: Long) {
                                    BitaidState.update { cur ->
                                        cur.copy(
                                            offlineMap = cur.offlineMap.copy(
                                                downloadedBytes = downloadedBytes,
                                                totalBytes = totalBytes,
                                            ),
                                        )
                                    }
                                }
                            },
                        )
                    } else {
                        err = "Tor failed: $torErr"
                    }
                }
                if (err.isEmpty() && destFile.isFile) {
                    com.bitaid.app.ui.invalidateMapBoundsCache(destFile.absolutePath)
                    BitaidState.update { cur ->
                        cur.copy(
                            offlineMap = cur.offlineMap.copy(
                                downloadingRegionId = null,
                                downloadedBytes = 0L,
                                totalBytes = 0L,
                                error = null,
                            ),
                        )
                    }
                    refreshInstalled(appCtx)
                } else {
                    BitaidState.update { cur ->
                        cur.copy(
                            offlineMap = cur.offlineMap.copy(
                                downloadingRegionId = null,
                                error = err.ifBlank { "Download failed" },
                            ),
                        )
                    }
                }
            } catch (e: Exception) {
                BitaidState.update { cur ->
                    cur.copy(
                        offlineMap = cur.offlineMap.copy(
                            downloadingRegionId = null,
                            error = e.message ?: "Download failed",
                        ),
                    )
                }
            } finally {
                busy.set(false)
            }
        }
    }
}
