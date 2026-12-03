package com.bitaid.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.bitaid.app.AppSnapshot
import com.bitaid.app.NativeBridge

/**
 * Responder Connect tab: dedicated access to the two case rooms whenever a case is active,
 * clearly separated into:
 *   1. Scene room (seated units + UnitMembers + caller ONLY)
 *   2. Coordination room (all accepted responders: seated + standby)
 */
@Composable
internal fun ConnectScreenBody(
    snap: AppSnapshot,
    onGoToEmergency: () -> Unit,
) {
    val activeCaseId = snap.location?.caseId ?: snap.activeOffer?.caseId ?: snap.alert?.caseId
    val isStandby = snap.seatStatus == "standby"
    var selectedRoom by remember(activeCaseId, isStandby) {
        mutableStateOf(if (isStandby) "all" else "scene")
    }
    var coordDraft by remember { mutableStateOf("") }

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column {
                Text("Connect", fontSize = 22.sp, fontWeight = FontWeight.Bold, color = BitaidDark)
                Text(
                    text = if (activeCaseId != null) {
                        "Case ${activeCaseId.take(8)} · encrypted rooms"
                    } else {
                        "Case chat rooms appear here when you join a case"
                    },
                    fontSize = 13.sp,
                    color = BitaidMuted,
                )
            }
            if (snap.location != null) {
                OutlinedButton(
                    onClick = onGoToEmergency,
                    shape = RoundedCornerShape(99.dp),
                    border = BorderStroke(1.5.dp, BitaidOrange),
                ) {
                    Text("Case map", fontSize = 12.sp, fontWeight = FontWeight.SemiBold, color = BitaidOrange)
                }
            }
        }

        // Room selector: clearly differentiates Seated+Caller vs All Accepted
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            RoomSelectorPill(
                title = "Seats & Caller",
                subtitle = "Tactical scene",
                count = snap.sceneMessages.size + snap.sceneStills.size + snap.sceneVoices.size + snap.callerUpdates.size,
                selected = selectedRoom == "scene",
                modifier = Modifier.weight(1f),
                onClick = { selectedRoom = "scene" },
            )
            RoomSelectorPill(
                title = "All Accepted",
                subtitle = "Seated + standby",
                count = snap.coordMessages.size,
                selected = selectedRoom == "all",
                modifier = Modifier.weight(1f),
                onClick = { selectedRoom = "all" },
            )
        }

        if (activeCaseId == null) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(18.dp),
                color = BitaidCard,
                border = BorderStroke(1.dp, BitaidBorder),
            ) {
                Column(
                    modifier = Modifier.padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text("No active case right now", fontSize = 16.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                    Text(
                        text = if (selectedRoom == "scene") {
                            "Seats & Caller is the tactical scene channel. Only seated responders, their UnitMembers, and the caller can read or send here."
                        } else {
                            "All Accepted is the coordination room for everyone who accepted (seated + standby) to coordinate seat releases or UnitMember sub-hires."
                        },
                        fontSize = 13.sp,
                        lineHeight = 19.sp,
                        color = BitaidMuted,
                    )
                }
            }
            return
        }

        if (selectedRoom == "scene") {
            if (isStandby) {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = BitaidOrange.copy(alpha = 0.12f),
                    border = BorderStroke(1.5.dp, BitaidOrange),
                ) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Text("Standby mode — scene room locked", fontSize = 15.sp, fontWeight = FontWeight.Bold, color = BitaidDark)
                        Text(
                            "The tactical scene room is restricted to seated units, their UnitMembers, and the caller. Use 'All Accepted' to coordinate with seated units.",
                            fontSize = 13.sp,
                            color = BitaidMuted,
                        )
                    }
                }
            } else {
                // Live caller updates
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = BitaidCard,
                    border = BorderStroke(1.dp, BitaidBorder),
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Text("Caller updates & triage", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                        if (snap.callerUpdates.isEmpty()) {
                            Text("No updates from caller yet.", fontSize = 12.sp, color = BitaidMuted)
                        } else {
                            HorizontalDivider(color = BitaidBorder)
                            snap.callerUpdates.forEach { upd ->
                                val isDuress = upd.startsWith("DURESS:")
                                Text(
                                    text = "• $upd",
                                    fontSize = 13.sp,
                                    fontWeight = if (isDuress) FontWeight.Bold else FontWeight.Normal,
                                    color = if (isDuress) BitaidRed else BitaidDark,
                                )
                            }
                        }
                    }
                }

                // Tactical quick calls + scene log
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = BitaidCard,
                    border = BorderStroke(1.dp, BitaidBorder),
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text("Tactical scene calls", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .horizontalScroll(rememberScrollState()),
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                        ) {
                            listOf("hold", "clear", "contact", "challenge", "bang", "taser", "shots", "resolved").forEach { call ->
                                val isDanger = call == "hold" || call == "challenge" || call == "shots"
                                OutlinedButton(
                                    onClick = { NativeBridge.sendSceneCall(activeCaseId, call, "") },
                                    shape = RoundedCornerShape(10.dp),
                                    border = BorderStroke(1.dp, if (isDanger) BitaidRed else BitaidBorder),
                                ) {
                                    Text(
                                        text = call.uppercase(),
                                        fontSize = 11.sp,
                                        fontWeight = FontWeight.Bold,
                                        color = if (isDanger) BitaidRed else BitaidDark,
                                    )
                                }
                            }
                        }
                        if (snap.unitMembers.isNotEmpty()) {
                            Text(
                                text = "Unit members: ${snap.unitMembers.joinToString(", ")}",
                                fontSize = 12.sp,
                                color = BitaidMuted,
                            )
                        }
                        if (snap.sceneStills.isNotEmpty()) {
                            HorizontalDivider(color = BitaidBorder)
                            SceneStillStrip(stills = snap.sceneStills)
                        }
                        HorizontalDivider(color = BitaidBorder)
                        SceneVoiceBar(
                            caseId = activeCaseId,
                            voices = snap.sceneVoices,
                            callbackNumber = snap.sceneCallbackNumber,
                        )
                        HorizontalDivider(color = BitaidBorder)
                        if (snap.sceneMessages.isEmpty()) {
                            Text("No tactical calls yet.", fontSize = 12.sp, color = BitaidMuted)
                        } else {
                            snap.sceneMessages.takeLast(15).forEach { msg ->
                                Text(
                                    text = "• [${msg.kind.uppercase()}] ${msg.sender.take(8)}: ${msg.body}",
                                    fontSize = 12.sp,
                                    color = BitaidDark,
                                )
                            }
                        }
                    }
                }
            }
        } else {
            // All Accepted: Coordination room (seated + standby)
            snap.closerStandby?.takeIf { it.confirmed }?.let { offer ->
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(16.dp),
                    color = BitaidCard,
                    border = BorderStroke(1.5.dp, BitaidOrange),
                ) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = "Closer standby unit available — add to your seat?",
                            fontSize = 14.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = BitaidDark,
                        )
                        Text(
                            text = "Add ${offer.standbyPubkey.take(8)} (ETA band ${offer.etaBand}) as a UnitMember under your bond.",
                            fontSize = 12.sp,
                            color = BitaidMuted,
                        )
                        Button(
                            onClick = {
                                NativeBridge.sendAddUnitMember(activeCaseId, offer.standbyPubkey, "standby")
                            },
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(12.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = BitaidOrange, contentColor = Color.White),
                        ) {
                            Text("Add to my seat (UnitMember)", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }

            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(16.dp),
                color = BitaidCard,
                border = BorderStroke(1.dp, BitaidBorder),
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Text("Coordination room (seated + standby)", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                    if (snap.coordMessages.isEmpty()) {
                        Text(
                            text = "Coordinate seat handoffs or UnitMember sub-hires here (280 chars max, hashed to BCAEN).",
                            fontSize = 12.sp,
                            color = BitaidMuted,
                        )
                    } else {
                        HorizontalDivider(color = BitaidBorder)
                        snap.coordMessages.takeLast(20).forEach { msg ->
                            Text(
                                text = "• ${msg.sender.take(8)}: ${msg.text}",
                                fontSize = 13.sp,
                                color = BitaidDark,
                            )
                        }
                    }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        OutlinedTextField(
                            value = coordDraft,
                            onValueChange = { if (it.length <= 280) coordDraft = it },
                            modifier = Modifier.weight(1f),
                            singleLine = true,
                            placeholder = { Text("Message (${coordDraft.length}/280)", fontSize = 12.sp) },
                        )
                        Button(
                            onClick = {
                                val trimmed = coordDraft.trim()
                                if (trimmed.isNotEmpty()) {
                                    NativeBridge.sendCoordPost(activeCaseId, trimmed)
                                    coordDraft = ""
                                }
                            },
                            shape = RoundedCornerShape(12.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = BitaidOrange, contentColor = Color.White),
                        ) {
                            Text("Send", fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun RoomSelectorPill(
    title: String,
    subtitle: String,
    count: Int,
    selected: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit,
) {
    Surface(
        modifier = modifier
            .clip(RoundedCornerShape(14.dp))
            .clickable(onClick = onClick),
        shape = RoundedCornerShape(14.dp),
        color = if (selected) BitaidOrange.copy(alpha = 0.14f) else BitaidCard,
        border = BorderStroke(if (selected) 1.5.dp else 1.dp, if (selected) BitaidOrange else BitaidBorder),
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Column {
                Text(
                    text = title,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Bold,
                    color = BitaidDark,
                )
                Text(
                    text = subtitle,
                    fontSize = 11.sp,
                    color = BitaidMuted,
                )
            }
            if (count > 0) {
                Box(
                    modifier = Modifier
                        .size(22.dp)
                        .clip(CircleShape)
                        .background(if (selected) BitaidOrange else BitaidSubtleFill),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = if (count > 99) "99" else "$count",
                        fontSize = 10.sp,
                        fontWeight = FontWeight.Bold,
                        color = if (selected) Color.White else BitaidDark,
                    )
                }
            }
        }
    }
}
