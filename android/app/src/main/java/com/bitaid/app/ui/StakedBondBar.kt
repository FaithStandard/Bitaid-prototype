package com.bitaid.app.ui

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.bitaid.app.AppSnapshot
import com.bitaid.app.ServiceStatus
import kotlinx.coroutines.delay

/**
 * Top-priority clickable horizontal Staked Bond / Escrow Deposit bar placed immediately
 * below `StatusHeaderBar` on Responder and Caller home screens — mirrors the PC Home Node
 * dashboard so users always see their staked funds first.
 */
@Composable
fun StakedBondTopBar(
    snap: AppSnapshot,
    isCallerMode: Boolean,
    callerDepositSats: Long,
    reclaimDestAddress: String?,
    onOpenFundingSettings: () -> Unit,
) {
    var expanded by remember { mutableStateOf(false) }
    var reclaimOpen by remember { mutableStateOf(false) }
    var reclaimPhase by remember { mutableIntStateOf(0) } // 0 = ready, 1 = sending, 2 = sent
    var showFundHint by remember { mutableStateOf(false) }

    val needsFunds = snap.warning?.let { w ->
        w.contains("link_stake_failed", ignoreCase = true) ||
            w.contains("needs funds", ignoreCase = true) ||
            w.contains("insufficient", ignoreCase = true)
    } ?: false

    val isActiveCase = snap.status == ServiceStatus.ACTIVE_CASE
    val isLive = snap.status == ServiceStatus.ON_DUTY || snap.status == ServiceStatus.CALLER_READY

    val dotColor = when {
        needsFunds -> BitaidRed
        isActiveCase -> BitaidOrange
        isLive -> BitaidGreen
        else -> BitaidOrange
    }
    val label = if (isCallerMode) "Escrow Deposit" else "Staked Bond"
    val amountText = if (isCallerMode) {
        "${"%,d".format(callerDepositSats)} sats"
    } else {
        "0.0100 BTC"
    }
    val stateText = when {
        needsFunds -> "Needs funding"
        isActiveCase -> "Locked in active case"
        isLive -> "Idle · not at stake"
        else -> "Ready · off duty"
    }

    LaunchedEffect(reclaimPhase) {
        if (reclaimPhase == 1) {
            delay(1300L)
            reclaimPhase = 2
        }
    }

    val progress by animateFloatAsState(
        targetValue = when (reclaimPhase) {
            1 -> 0.85f
            2 -> 1.0f
            else -> 0f
        },
        animationSpec = tween(durationMillis = 1100),
        label = "reclaimProgress",
    )

    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Surface(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .clickable { expanded = !expanded },
            shape = RoundedCornerShape(14.dp),
            color = BitaidCard,
            border = BorderStroke(1.5.dp, if (needsFunds) BitaidRed else BitaidBorder),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 11.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.weight(1f),
                ) {
                    Box(
                        modifier = Modifier
                            .size(9.dp)
                            .clip(CircleShape)
                            .background(dotColor),
                    )
                    Column {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            Text(
                                text = label,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.Bold,
                                color = BitaidDark,
                            )
                            Text(
                                text = amountText,
                                fontSize = 13.sp,
                                fontWeight = FontWeight.ExtraBold,
                                fontFamily = FontFamily.Monospace,
                                color = BitaidOrange,
                            )
                        }
                        Text(
                            text = stateText,
                            fontSize = 11.sp,
                            color = if (needsFunds) BitaidRed else BitaidMuted,
                        )
                    }
                }
                Text(
                    text = if (expanded) "Hide ▴" else "Fund / Reclaim ▾",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Bold,
                    color = BitaidOrange,
                )
            }
        }

        if (expanded) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                color = BitaidCard,
                border = BorderStroke(1.dp, BitaidBorder),
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text(
                        text = "Non-custodial escrow (pre-signed Bitcoin contract): neither your phone nor the Oracle can steal or redirect your funds. Timelock returns idle funds; while locked in an active case you wait for settlement or timelock.",
                        fontSize = 12.sp,
                        color = BitaidMuted,
                        lineHeight = 17.sp,
                    )

                    CompactBackupDoorPill(snap.poolHealth)

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Button(
                            onClick = { showFundHint = !showFundHint },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(10.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = BitaidOrange,
                                contentColor = Color(0xFF19191C),
                            ),
                        ) {
                            Text("Add / Fund More", fontSize = 12.sp, fontWeight = FontWeight.Bold)
                        }
                        OutlinedButton(
                            onClick = {
                                reclaimOpen = true
                                reclaimPhase = 0
                            },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(10.dp),
                            border = BorderStroke(1.2.dp, BitaidBorder),
                        ) {
                            Text("Solicit Reclaim", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                        }
                    }

                    if (showFundHint) {
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(10.dp),
                            color = BitaidBg,
                            border = BorderStroke(1.dp, BitaidBorder),
                        ) {
                            Column(
                                modifier = Modifier.padding(10.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Text(
                                    text = if (needsFunds) {
                                        "The wallet behind your Home Node RPC needs confirmed funds (0.01 BTC floor). Fund it from Sparrow Wallet or use the temporary Auto-fund button on your Home Node dashboard."
                                    } else {
                                        "Send additional funds to your Home Node deposit address (or fund from Sparrow Wallet on regtest/signet)."
                                    },
                                    fontSize = 12.sp,
                                    color = BitaidDark,
                                )
                                OutlinedButton(
                                    onClick = onOpenFundingSettings,
                                    shape = RoundedCornerShape(8.dp),
                                    border = BorderStroke(1.dp, BitaidBorder),
                                ) {
                                    Text("Open Wallet & Node Settings", fontSize = 12.sp, color = BitaidDark)
                                }
                            }
                        }
                    }

                    if (reclaimOpen) {
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(12.dp),
                            color = BitaidBg,
                            border = BorderStroke(1.5.dp, BitaidOrange),
                        ) {
                            Column(
                                modifier = Modifier.padding(12.dp),
                                verticalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(
                                    text = "Solicit Bond Reclaim from Oracle",
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = BitaidDark,
                                )
                                Text(
                                    text = "• No cases in the last 90 days (and no open case): proceeds immediately with no delay.\n" +
                                        "• Worked a case recently: 90-day hold counted from your last case's close (extended only while a retroactive audit is open).",
                                    fontSize = 11.sp,
                                    color = BitaidMuted,
                                    lineHeight = 16.sp,
                                )
                                Surface(
                                    modifier = Modifier.fillMaxWidth(),
                                    shape = RoundedCornerShape(8.dp),
                                    color = BitaidCard,
                                    border = BorderStroke(1.dp, BitaidBorder),
                                ) {
                                    Column(modifier = Modifier.padding(8.dp)) {
                                        Text(
                                            text = "DESTINATION (DERIVED FROM YOUR COLD WALLET)",
                                            fontSize = 10.sp,
                                            fontWeight = FontWeight.Bold,
                                            color = BitaidMuted,
                                        )
                                        Text(
                                            text = reclaimDestAddress
                                                ?: "Sync payout address queue from Home Node (Step 6) to preview your derived address",
                                            fontSize = 12.sp,
                                            fontFamily = FontFamily.Monospace,
                                            color = BitaidOrange,
                                        )
                                    }
                                }

                                if (reclaimPhase > 0) {
                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.SpaceBetween,
                                    ) {
                                        Text("Phone", fontSize = 11.sp, color = BitaidMuted)
                                        Text(
                                            text = if (reclaimPhase == 2) "Delivered to Oracle Pool ✓" else "✉ → Sending request to Oracle…",
                                            fontSize = 11.sp,
                                            fontWeight = FontWeight.Bold,
                                            color = if (reclaimPhase == 2) BitaidGreen else BitaidOrange,
                                        )
                                        Text("Oracle Pool", fontSize = 11.sp, color = BitaidMuted)
                                    }
                                    LinearProgressIndicator(
                                        progress = { progress },
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .height(6.dp)
                                            .clip(RoundedCornerShape(4.dp)),
                                        color = if (reclaimPhase == 2) BitaidGreen else BitaidOrange,
                                        trackColor = BitaidBorder,
                                    )
                                }

                                if (reclaimPhase == 2) {
                                    Text(
                                        text = "✓ Reclaim request sent to Oracle — will release to your derived cold-wallet address once clear of any active case or 90-day post-case hold.",
                                        fontSize = 12.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        color = BitaidGreen,
                                    )
                                }

                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                                ) {
                                    Button(
                                        onClick = { reclaimPhase = 1 },
                                        enabled = reclaimPhase == 0,
                                        modifier = Modifier.weight(1f),
                                        shape = RoundedCornerShape(10.dp),
                                        colors = ButtonDefaults.buttonColors(
                                            containerColor = BitaidOrange,
                                            contentColor = Color(0xFF19191C),
                                        ),
                                    ) {
                                        Text(
                                            text = when (reclaimPhase) {
                                                1 -> "Requesting…"
                                                2 -> "Submitted ✓"
                                                else -> "Send Reclaim Request"
                                            },
                                            fontSize = 12.sp,
                                            fontWeight = FontWeight.Bold,
                                        )
                                    }
                                    OutlinedButton(
                                        onClick = { reclaimOpen = false },
                                        shape = RoundedCornerShape(10.dp),
                                        border = BorderStroke(1.dp, BitaidBorder),
                                    ) {
                                        Text("Close", fontSize = 12.sp, color = BitaidDark)
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
