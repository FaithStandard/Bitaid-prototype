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
        OfflineRegion(
            id = "el-salvador",
            name = "El Salvador",
            approxMb = 52,
            defaultUrl = "https://download.mapsforge.org/maps/v5/central-america/el-salvador.map",
            sha256 = "",
            minLat = 13.0,
            maxLat = 14.5,
            minLon = -90.2,
            maxLon = -87.6,
        ),
        OfflineRegion(
            id = "central-america",
            name = "Central America",
            approxMb = 195,
            defaultUrl = "https://download.mapsforge.org/maps/v5/central-america.map",
            sha256 = "",
            minLat = 7.0,
            maxLat = 18.6,
            minLon = -92.3,
            maxLon = -77.1,
        ),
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
