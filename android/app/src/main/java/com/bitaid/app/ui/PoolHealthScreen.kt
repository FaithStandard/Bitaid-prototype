package com.bitaid.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.bitaid.app.PoolHealthSnapshot
import java.util.Locale

private fun doorColor(state: String): Color = when (state) {
    "available" -> BitaidGreen
    "unavailable" -> BitaidRed
    else -> BitaidOrange
}

private fun doorDisplayText(state: String): String = when (state) {
    "available" -> "Available"
    "unavailable" -> "Unavailable"
    else -> "Unknown"
}

private fun formatShare(share: Double?): String = if (share != null && share.isFinite()) {
    String.format(Locale.US, "%.1f%%", share * 100.0)
} else {
    "No data"
}

/**
 * Compact summary row shown inside `StakedBondTopBar` before funding or reclaiming (Spec B.1).
 * Never displays "unknown" as "available" and never displays "0%" when there are no spends.
 */
@Composable
fun CompactBackupDoorPill(health: PoolHealthSnapshot) {
    val prefColor = doorColor(health.preferredState)
    val fbColor = doorColor(health.fallbackState)
    val spendSummary = if (!health.hasData || health.generations.isEmpty()) {
        "Pool health: No data"
    } else {
        val g = health.generations.first()
        val warn = if (g.insurerWarning) " · Insurer warning" else ""
        "Gen ${g.keyGeneration} fallback: ${formatShare(g.rollingFallbackShare)} (${g.trend})$warn"
    }

    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(10.dp),
        color = BitaidBg,
        border = BorderStroke(
            1.dp,
            if (health.stallExitState == "stall_exit_unbacked") BitaidRed else BitaidBorder,
        ),
    ) {
        Column(
            modifier = Modifier.padding(10.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Text(
                text = health.stallExitLabel,
                fontSize = 12.sp,
                fontWeight = FontWeight.Bold,
                color = if (health.stallExitState == "stall_exit_unbacked") BitaidRed else BitaidDark,
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                DoorDotLabel("Preferred", health.preferredState, prefColor)
                DoorDotLabel("Backup", health.fallbackState, fbColor)
            }
            Text(
                text = spendSummary,
                fontSize = 11.sp,
                fontFamily = FontFamily.Monospace,
                color = if (health.generations.any { it.insurerWarning }) BitaidRed else BitaidMuted,
            )
        }
    }
}

@Composable
private fun DoorDotLabel(label: String, state: String, color: Color) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(5.dp),
    ) {
        Box(
            modifier = Modifier
                .size(8.dp)
                .clip(CircleShape)
                .background(color),
        )
        Text(
            text = "$label: ${doorDisplayText(state)}",
            fontSize = 11.sp,
            fontWeight = FontWeight.SemiBold,
            color = BitaidDark,
        )
    }
}

/**
 * Backup door availability view (Spec B.1): preferred signing and committee backup are always
 * shown separately. Unknown is never shown as available.
 */
@Composable
fun BackupDoorStatusCard(health: PoolHealthSnapshot) {
    val unbacked = health.stallExitState == "stall_exit_unbacked"
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
            text = "Backup door availability (Spec B.1)",
            fontSize = 14.sp,
            fontWeight = FontWeight.Bold,
            color = BitaidDark,
        )
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(10.dp),
            color = BitaidBg,
            border = BorderStroke(1.dp, if (unbacked) BitaidRed else BitaidBorder),
        ) {
            Column(
                modifier = Modifier.padding(10.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text(
                    text = health.stallExitLabel,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold,
                    color = if (unbacked) BitaidRed else BitaidDark,
                )
                HorizontalDivider(color = BitaidBorder)
                DoorStatusRow("Preferred door", health.preferredState, health.preferredDetail)
                HorizontalDivider(color = BitaidBorder)
                DoorStatusRow("Committee backup door", health.fallbackState, health.fallbackDetail)
                if (health.committeeActive != null && health.committeeTotal != null && health.committeeThreshold != null) {
                    Text(
                        text = "Committed archivists active: ${health.committeeActive} / ${health.committeeTotal} (need ${health.committeeThreshold})",
                        fontSize = 11.sp,
                        fontFamily = FontFamily.Monospace,
                        color = BitaidMuted,
                    )
                }
            }
        }
        if (unbacked) {
            Text(
                text = "Stall exit unbacked: neither preferred signing nor the committee backup door is available.",
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
                color = BitaidRed,
            )
        } else if (health.needsRefreshBeforeNextAlert) {
            Text(
                text = "Committee backup lost quorum: refresh output before the next alert. Ordinary incident eligibility stays intact.",
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
                color = BitaidOrange,
            )
        }
        Text(
            text = health.recoveryNote,
            fontSize = 11.sp,
            color = BitaidMuted,
            lineHeight = 15.sp,
        )
    }
}

@Composable
private fun DoorStatusRow(title: String, state: String, detail: String) {
    val col = doorColor(state)
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(title, fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(5.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(7.dp)
                        .clip(CircleShape)
                        .background(col),
                )
                Text(
                    text = doorDisplayText(state),
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold,
                    color = col,
                )
            }
        }
        Text(detail, fontSize = 11.sp, color = BitaidMuted, lineHeight = 15.sp)
    }
}

/**
 * Pool health view (Spec B.1): per key generation, epoch, and purpose counts of confirmed
 * two-door spends. Empty sample renders "No data" — never 0%.
 */
@Composable
fun PoolHealthCard(health: PoolHealthSnapshot) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text(
            text = "Pool health — two-door spends (Spec B.1)",
            fontSize = 14.sp,
            fontWeight = FontWeight.Bold,
            color = BitaidDark,
        )
        Text(
            text = "Confirmed eligible two-door spends only (legacy, recovery, and unrelated spends excluded). Empty sample means no data.",
            fontSize = 11.sp,
            color = BitaidMuted,
            lineHeight = 15.sp,
        )

        if (!health.hasData || health.rows.isEmpty()) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(10.dp),
                color = BitaidBg,
                border = BorderStroke(1.dp, BitaidBorder),
            ) {
                Text(
                    text = "No data — no confirmed two-door spends observed yet.",
                    fontSize = 12.sp,
                    color = BitaidMuted,
                    modifier = Modifier.padding(10.dp),
                )
            }
        } else {
            health.generations.forEach { g ->
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(10.dp),
                    color = BitaidBg,
                    border = BorderStroke(1.dp, if (g.insurerWarning) BitaidRed else BitaidBorder),
                ) {
                    Column(
                        modifier = Modifier.padding(10.dp),
                        verticalArrangement = Arrangement.spacedBy(2.dp),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(
                                text = "Key gen ${g.keyGeneration} · epoch ≤ ${g.latestEpoch}",
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Bold,
                                color = BitaidDark,
                            )
                            Text(
                                text = formatShare(g.rollingFallbackShare),
                                fontSize = 12.sp,
                                fontWeight = FontWeight.Bold,
                                fontFamily = FontFamily.Monospace,
                                color = if (g.insurerWarning) BitaidRed else BitaidDark,
                            )
                        }
                        Text(
                            text = "n=${g.sampleInWindow} · trend: ${g.trend}" +
                                if (g.insurerWarning) " · Warning for insurers" else "",
                            fontSize = 11.sp,
                            color = if (g.insurerWarning) BitaidRed else BitaidMuted,
                        )
                    }
                }
            }

            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(10.dp),
                color = BitaidBg,
                border = BorderStroke(1.dp, BitaidBorder),
            ) {
                Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(modifier = Modifier.fillMaxWidth()) {
                        Text("Gen/Ep", fontSize = 10.sp, fontWeight = FontWeight.Bold, color = BitaidMuted, modifier = Modifier.weight(1.1f))
                        Text("Purpose", fontSize = 10.sp, fontWeight = FontWeight.Bold, color = BitaidMuted, modifier = Modifier.weight(1.4f))
                        Text("P/F", fontSize = 10.sp, fontWeight = FontWeight.Bold, color = BitaidMuted, modifier = Modifier.weight(0.8f))
                        Text("Share", fontSize = 10.sp, fontWeight = FontWeight.Bold, color = BitaidMuted, modifier = Modifier.weight(0.9f))
                    }
                    health.rows.forEach { r ->
                        HorizontalDivider(color = BitaidBorder)
                        Row(modifier = Modifier.fillMaxWidth()) {
                            Text("g${r.keyGeneration}/e${r.epoch}", fontSize = 11.sp, fontFamily = FontFamily.Monospace, color = BitaidDark, modifier = Modifier.weight(1.1f))
                            Text(r.purpose, fontSize = 11.sp, fontFamily = FontFamily.Monospace, color = BitaidDark, modifier = Modifier.weight(1.4f))
                            Text("${r.preferred}/${r.fallback}", fontSize = 11.sp, fontFamily = FontFamily.Monospace, color = BitaidDark, modifier = Modifier.weight(0.8f))
                            Text(formatShare(r.fallbackShare), fontSize = 11.sp, fontFamily = FontFamily.Monospace, color = BitaidDark, modifier = Modifier.weight(0.9f))
                        }
                    }
                }
            }
        }

        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            health.caveats.forEach { caveat ->
                Text(
                    text = "• $caveat",
                    fontSize = 10.sp,
                    color = BitaidMuted,
                    lineHeight = 14.sp,
                )
            }
        }
    }
}
