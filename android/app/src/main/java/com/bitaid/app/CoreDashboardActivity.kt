package com.bitaid.app

import android.annotation.SuppressLint
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Bundle
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Toast
import androidx.activity.compose.setContent
import androidx.appcompat.app.AppCompatActivity
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import com.bitaid.app.ui.BitaidBg
import com.bitaid.app.ui.BitaidBorder
import com.bitaid.app.ui.BitaidCard
import com.bitaid.app.ui.BitaidDark
import com.bitaid.app.ui.BitaidMuted
import com.bitaid.app.ui.BitaidOrange
import com.bitaid.app.ui.BitaidTheme

/**
 * Recycled-phone Bitaid Core launcher activity (`design/core_app.md`).
 * Hosts a locked-down loopback-only WebView (`127.0.0.1:7490`) over `CoreHostService` so a spare
 * Android 10+ phone runs the exact same Bitaid Core dashboard as Windows/Linux/Docker.
 */
class CoreDashboardActivity : AppCompatActivity() {

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            BitaidTheme(darkTheme = true) {
                var host by remember { mutableStateOf(CoreHostStore.state) }
                DisposableEffect(Unit) {
                    val l: (CoreHostState) -> Unit = { next -> runOnUiThread { host = next } }
                    CoreHostStore.addListener(l)
                    onDispose { CoreHostStore.removeListener(l) }
                }

                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(BitaidBg)
                        .padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column {
                            Text("Bitaid Core (preview)", fontSize = 18.sp, fontWeight = FontWeight.Bold, color = BitaidDark)
                            Text(
                                text = if (host.running) "Loopback dashboard running (127.0.0.1:7490)" else "Stopped · dashboard & proof-cache preview",
                                fontSize = 12.sp,
                                color = BitaidMuted,
                                fontFamily = FontFamily.Monospace,
                            )
                        }
                        if (host.running) {
                            OutlinedButton(
                                onClick = { stopCoreService() },
                                shape = RoundedCornerShape(10.dp),
                                border = BorderStroke(1.dp, BitaidBorder),
                            ) {
                                Text("Stop Core", color = BitaidDark)
                            }
                        } else {
                            Button(
                                onClick = { startCoreService() },
                                shape = RoundedCornerShape(10.dp),
                                colors = ButtonDefaults.buttonColors(containerColor = BitaidOrange, contentColor = Color(0xFF19191C)),
                            ) {
                                Text("Start Core", fontWeight = FontWeight.Bold)
                            }
                        }
                    }

                    if (host.error.isNotBlank()) {
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(10.dp),
                            color = Color(0xFF3A1C1C),
                            border = BorderStroke(1.dp, Color(0xFFD32F2F)),
                        ) {
                            Text(host.error, color = Color(0xFFFFB4B4), fontSize = 12.sp, modifier = Modifier.padding(10.dp))
                        }
                    }

                    if (host.running) {
                        val localUrl = if (host.lanCode.isNotBlank()) {
                            "http://127.0.0.1:7490/?code=${host.lanCode}"
                        } else {
                            "http://127.0.0.1:7490/"
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            OutlinedButton(
                                onClick = {
                                    val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                    cm.setPrimaryClip(ClipData.newPlainText("Bitaid Core Code", host.lanCode))
                                    Toast.makeText(this@CoreDashboardActivity, "LAN pairing code copied", Toast.LENGTH_SHORT).show()
                                },
                                shape = RoundedCornerShape(10.dp),
                                border = BorderStroke(1.dp, BitaidBorder),
                            ) {
                                Text("Copy LAN code", color = BitaidDark, fontSize = 12.sp)
                            }
                        }
                        Surface(
                            modifier = Modifier
                                .fillMaxWidth()
                                .weight(1f),
                            shape = RoundedCornerShape(14.dp),
                            color = BitaidCard,
                            border = BorderStroke(1.dp, BitaidBorder),
                        ) {
                            AndroidView(
                                modifier = Modifier.fillMaxSize(),
                                factory = { ctx ->
                                    WebView(ctx).apply {
                                        settings.javaScriptEnabled = true
                                        settings.domStorageEnabled = false
                                        webViewClient = object : WebViewClient() {
                                            override fun shouldOverrideUrlLoading(
                                                view: WebView?,
                                                request: WebResourceRequest?,
                                            ): Boolean {
                                                val h = request?.url?.host.orEmpty()
                                                // Strictly lock WebView to loopback only.
                                                return h != "127.0.0.1" && h != "localhost"
                                            }
                                        }
                                        loadUrl(localUrl)
                                    }
                                },
                                update = { wv ->
                                    if (wv.url != localUrl) {
                                        wv.loadUrl(localUrl)
                                    }
                                },
                            )
                        }
                    } else {
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(14.dp),
                            color = BitaidCard,
                            border = BorderStroke(1.dp, BitaidBorder),
                        ) {
                            Column(
                                modifier = Modifier.padding(16.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text("Recycled-phone Tier-1 Home Core", fontSize = 15.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                                Text(
                                    "• Keeps core_identity.hex, own.keys, and proof_cache/ on internal flash.\n" +
                                        "• Pair your daily phone from the dashboard once started.\n" +
                                        "• Hold battery around 80% max charge (or use a smart plug cycle) in a ventilated spot.",
                                    fontSize = 13.sp,
                                    color = BitaidMuted,
                                )
                            }
                        }
                    }
                }
            }
        }
    }

    private fun startCoreService() {
        val intent = Intent(this, CoreHostService::class.java).apply {
            action = CoreHostService.ACTION_START
            putExtra(CoreHostService.EXTRA_LAN, false)
        }
        ContextCompat.startForegroundService(this, intent)
    }

    private fun stopCoreService() {
        val intent = Intent(this, CoreHostService::class.java).apply {
            action = CoreHostService.ACTION_STOP
        }
        startService(intent)
    }
}
