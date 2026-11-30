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

data class OfflineMapState(
    val downloadingRegionId: String? = null,
    val downloadedBytes: Long = 0L,
    val totalBytes: Long = 0L,
    val error: String? = null,
    val installedMapPath: String? = null,
    val installedRegionName: String? = null,
)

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
        OfflineRegion("spain-madrid", "Spain (Madrid)", 45, "https://download.mapsforge.org/maps/v5/europe/spain/madrid.map", "", 39.85, 41.20, -4.60, -3.05),
        OfflineRegion("spain-cataluna", "Spain (Catalunya)", 85, "https://download.mapsforge.org/maps/v5/europe/spain/cataluna.map", "", 40.50, 42.90, 0.15, 3.35),
        OfflineRegion("spain-andalucia", "Spain (Andalucia)", 110, "https://download.mapsforge.org/maps/v5/europe/spain/andalucia.map", "", 35.95, 38.75, -7.55, -1.60),
        OfflineRegion("spain", "Spain", 620, "https://download.mapsforge.org/maps/v5/europe/spain.map", "", 35.9, 43.9, -9.4, 4.4),
        OfflineRegion("portugal", "Portugal", 180, "https://download.mapsforge.org/maps/v5/europe/portugal.map", "", 36.9, 42.2, -9.6, -6.1),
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

    fun regionForPosition(lat: Double, lon: Double): OfflineRegion? {
        if (!lat.isFinite() || !lon.isFinite()) return null
        return REGIONS
            .filter { lat in it.minLat..it.maxLat && lon in it.minLon..it.maxLon }
            .minByOrNull { it.approxMb }
    }

    private fun mapDir(context: Context): File = File(context.filesDir, "offline_maps")

    fun refreshInstalled(context: Context) {
        val dir = mapDir(context)
        val found = dir.listFiles()?.firstOrNull { f ->
            f.isFile && f.name.endsWith(".map") && f.length() > 20L
        }
        val regionName = found?.let { f ->
            val id = f.name.removeSuffix(".map")
            REGIONS.firstOrNull { it.id == id }?.name ?: id
        }
        BitaidState.update { cur ->
            cur.copy(
                offlineMap = cur.offlineMap.copy(
                    installedMapPath = found?.absolutePath,
                    installedRegionName = regionName,
                ),
            )
        }
    }

    fun deleteInstalled(context: Context) {
        val dir = mapDir(context)
        dir.listFiles()?.forEach { f ->
            if (f.name.endsWith(".map") || f.name.endsWith(".map.part")) {
                f.delete()
            }
        }
        com.bitaid.app.ui.invalidateMapBoundsCache()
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
                            offlineMap = OfflineMapState(
                                installedMapPath = destFile.absolutePath,
                                installedRegionName = regionName,
                            ),
                        )
                    }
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
