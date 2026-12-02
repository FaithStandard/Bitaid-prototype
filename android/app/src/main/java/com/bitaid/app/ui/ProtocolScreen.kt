package com.bitaid.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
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

private data class ProtocolRuleSection(
    val id: String,
    val badge: String,
    val title: String,
    val summary: String,
    val highlight: Boolean = false,
    val bullets: List<Pair<String, String>>,
)

private val PROTOCOL_SECTIONS = listOf(
    ProtocolRuleSection(
        id = "nap",
        badge = "CORE",
        title = "Non-Aggression Principle (NAP)",
        summary = "The standard every responder must follow on scene.",
        highlight = true,
        bullets = listOf(
            "Defense of the innocent only" to
                "Intervene strictly to stop ongoing or imminent aggression against a caller, or to render urgent medical/safety aid.",
            "Necessary & proportionate force" to
                "Use only the minimum force needed to stop the threat. Never retaliate, pursue after the threat ends, or initiate force against non-aggressors.",
            "No intervention in misuse" to
                "If the caller started the fight, staged the alert, or called to harass someone, do not intervene — document safely and mark misuse in your ballot.",
            "Accountability" to
                "Excess force forfeits your payout and exposes your responder bond to arbitration.",
        ),
    ),
    ProtocolRuleSection(
        id = "accept",
        badge = "CASE",
        title = "Accepting a case & boundaries",
        summary = "Seats, ranking, releasing early, and no-show rules.",
        bullets = listOf(
            "Only accept if you can go now" to
                "Accepting commits your exposure bond if you are seated. Never accept just to see the location.",
            "20-second seating window" to
                "Seats are ranked by track record (labor score), ETA, and bond. Unseated responders stay on standby with zero bond locked.",
            "Can't make it? Release early" to
                "Tap 'Release seat' before your ETA grace window to free the seat for standby with zero bond penalty (2 free timely releases per 20 cases).",
            "Silent no-show forfeits bond" to
                "Holding a seat without arriving or releasing forfeits your exposure bond at settlement.",
        ),
    ),
    ProtocolRuleSection(
        id = "pay",
        badge = "PAY",
        title = "Pots, roles & caller cancel",
        summary = "How the caller's locked escrows pay out.",
        bullets = listOf(
            "1 · Deposit stake" to
                "Caller's anti-misuse bond. Returned to the caller on honest use; forfeited only on proven misuse. Never a responder payout.",
            "2.A · Documentation / 2.B · Intervention" to
                "Arrival bounty split by the caller's ratio among verified documenters and interveners on scene.",
            "3 · Success reward" to
                "Paid when the emergency is resolved, or at a good-faith share if responders tried honestly but could not resolve it.",
            "Caller cancel after accept" to
                "If the caller cancels after responders accept, all accepted non-released seats split the arrival bounty equally; deposit and reward return to the caller.",
        ),
    ),
    ProtocolRuleSection(
        id = "comms",
        badge = "COMMS",
        title = "Scene channel, coordination & evidence",
        summary = "Two separate rooms and why recording protects you.",
        bullets = listOf(
            "Tactical scene channel" to
                "Seated units, their UnitMembers, and the caller only. Use short safety calls (HOLD, CLEAR, CONTACT, RESOLVED).",
            "Coordination room (all accepted)" to
                "Seated + standby responders. Use it for handoffs or adding a closer standby as a UnitMember under your seat after confirmation.",
            "Record on arrival" to
                "Video/audio and your GPS track are your proof in arbitration. Transcripts are hashed onto BCAEN so nobody can rewrite what happened.",
        ),
    ),
    ProtocolRuleSection(
        id = "vote",
        badge = "VOTE",
        title = "Voting & arbitration",
        summary = "How cases settle on-chain.",
        bullets = listOf(
            "Blind seat ballot" to
                "When the case ends, every seated responder votes on each seat's role (Intervened, Documented, There, Absent), whether resolved, and any misuse.",
            "Fast consensus, gated escalation" to
                "Unanimous ballots settle directly. Disputes escalate to randomly drawn bonded arbitrators (3 → 7 → 15 → 30 → 60 → 90 gated review).",
            "Duress PIN" to
                "If a caller enters a duress PIN, their screen looks cancelled while responders receive a silent DURESS alert. Never stand down on a duress alert.",
        ),
    ),
)

@Composable
internal fun ProtocolScreenBody(isCallerMode: Boolean) {
    var expandedId by remember { mutableStateOf("nap") }

    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(
                text = "Bitaid Protocol",
                fontSize = 22.sp,
                fontWeight = FontWeight.Bold,
                color = BitaidDark,
            )
            Text(
                text = if (isCallerMode) {
                    "How protection, escrows, and responder boundaries work."
                } else {
                    "The rules of the game: NAP standard, seat boundaries, pay, and voting."
                },
                fontSize = 13.sp,
                color = BitaidMuted,
            )
        }

        PROTOCOL_SECTIONS.forEach { sec ->
            val open = expandedId == sec.id
            val borderColor = when {
                sec.highlight -> BitaidOrange
                open -> BitaidDark
                else -> BitaidBorder
            }
            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .clickable { expandedId = if (open) "" else sec.id },
                shape = RoundedCornerShape(16.dp),
                color = BitaidCard,
                border = BorderStroke(if (sec.highlight || open) 1.5.dp else 1.dp, borderColor),
            ) {
                Column(
                    modifier = Modifier.padding(14.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(10.dp),
                    ) {
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(8.dp))
                                .background(if (sec.highlight) BitaidOrange else BitaidSubtleFill)
                                .padding(horizontal = 8.dp, vertical = 4.dp),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                text = sec.badge,
                                fontSize = 10.sp,
                                fontWeight = FontWeight.Bold,
                                color = if (sec.highlight) Color.White else BitaidDark,
                            )
                        }
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = sec.title,
                                fontSize = 15.sp,
                                fontWeight = FontWeight.Bold,
                                color = BitaidDark,
                            )
                            Text(
                                text = sec.summary,
                                fontSize = 12.sp,
                                color = BitaidMuted,
                            )
                        }
                        Text(
                            text = if (open) "▴" else "▾",
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Bold,
                            color = if (sec.highlight) BitaidOrange else BitaidMuted,
                        )
                    }

                    if (open) {
                        HorizontalDivider(color = BitaidBorder)
                        sec.bullets.forEach { (head, body) ->
                            Row(
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                                verticalAlignment = Alignment.Top,
                            ) {
                                Box(
                                    modifier = Modifier
                                        .padding(top = 6.dp)
                                        .size(6.dp)
                                        .clip(CircleShape)
                                        .background(if (sec.highlight) BitaidOrange else BitaidMuted),
                                )
                                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                    Text(
                                        text = head,
                                        fontSize = 13.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        color = BitaidDark,
                                    )
                                    Text(
                                        text = body,
                                        fontSize = 12.sp,
                                        lineHeight = 18.sp,
                                        color = BitaidMuted,
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
