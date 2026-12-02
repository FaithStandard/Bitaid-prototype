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

// Content follows the v6 specification: §5.2 (seats), §10 (arbitration), §11.2 (evidence),
// §11.4 (intervention), §11.5 (cancel), §11.6 (use of force), §14.4 (law). Keep it in step with
// the paper; it is the paper's rules in short, not a separate policy.
private val PROTOCOL_SECTIONS = listOf(
    ProtocolRuleSection(
        id = "nap",
        badge = "CORE",
        title = "The standard: non-aggression",
        summary = "Who started the force, and what yours was for.",
        highlight = true,
        bullets = listOf(
            "The principle" to
                "No one may initiate force against a person or their property. Force used in answer to it is not aggression: " +
                "protecting the victim, stopping the threat, recovering what was taken. Every case is judged on that: " +
                "who initiated the force and who answered it, as the footage shows.",
            "The threat must be real, and you must see it" to
                "Go all out only once the threat is observable from where you stand: an act, a weapon, someone fleeing with " +
                "what they took. The caller saying \"that's him\" is not enough, nor is another responder's fire (take cover " +
                "and look). Until then act with caution: shield, extract, separate, record.",
            "Mis-targeting is the line" to
                "Force on someone who was clearly no threat costs everything: expulsion for good, your bond and your " +
                "insurer's first layer. Being the client never defines the threat; the caller can be the aggressor.",
            "Force is judged by its purpose, not its size" to
                "No cap on escalation beyond chivalry and the law where you are. Lethal force against a lethal threat, " +
                "while it lasts, is aid. Out of bounds whatever the size: punishment, revenge, humiliation, torture, " +
                "forcing a confession or information, hurting or killing someone already subdued.",
            "Stop when the threat stops" to
                "Force continues only until the threat is actually suppressed, not just assumed to be: a restrained " +
                "person can still run or bite. A blow that overruns the threat in the heat of a fight costs a margin; " +
                "hurting someone for anything but the aid costs the bond.",
            "The doubt goes to you" to
                "When the footage leaves a question open, the answer is the one that clears the responder. Penalties " +
                "need footage that shows the departure plainly.",
        ),
    ),
    ProtocolRuleSection(
        id = "goal",
        badge = "GOAL",
        title = "What you are there to achieve",
        summary = "The objectives the caller pays for.",
        bullets = listOf(
            "Objectives" to
                "Get the covered person out, secure the place, give first aid, and deal with the threat: from scaring " +
                "it off, to holding the aggressor for handover, to neutralising it when it is lethal. Recovering what " +
                "was taken counts too.",
            "The ground you act on" to
                "The same ground private security already works on: legitimate defence of yourself and of third " +
                "parties, reasonable force to stop an aggression in progress, and citizen's arrest of someone the " +
                "footage shows committing the crime. Bitaid adds no powers beyond these, and forbids none of them.",
            "Holding someone" to
                "Hold only as long as needed, or until handover to the authorities, and never past the case's " +
                "endpoint. Releasing at the endpoint is never a failure.",
            "Bounty for the attempt, reward for the result" to
                "The arrival bounty pays whoever intervened or documented, whether or not it worked. The outcome reward " +
                "pays only for an outcome actually achieved against a real threat by the endpoint (or a good-faith " +
                "share if you tried and it failed through no fault of yours).",
        ),
    ),
    ProtocolRuleSection(
        id = "rec",
        badge = "REC",
        title = "Recording is mandatory",
        summary = "Every unit documents. The footage audits every act.",
        bullets = listOf(
            "Record from arrival to the endpoint" to
                "What no source captured cannot be found true. No footage of your presence and your act means no pay, " +
                "and no defence if your force is questioned.",
            "Proof, not stories" to
                "The case is decided on video of what happened, not on who says what. Statements made afterwards weigh " +
                "least and never decide anything alone. Catch the crime in progress on camera before going all out.",
            "Documentation pays" to
                "Being present and recording is documentation, even when your presence alone deters, and it earns " +
                "documenter credit. Outside footage (shop CCTV, a bystander's phone) counts when uploaded with its " +
                "origin, but never decides alone.",
        ),
    ),
    ProtocolRuleSection(
        id = "law",
        badge = "LAW",
        title = "Bitaid and local law",
        summary = "It enforces no law, and protects you from none.",
        bullets = listOf(
            "Its own canon, not statutes" to
                "Verdicts judge conduct by the non-aggression standard above, never by a penal code, and pay or forfeit " +
                "accordingly.",
            "No immunity" to
                "What local law makes of the same act is outside the protocol. You can meet every Bitaid rule and still " +
                "face a local charge, and the same footage that proves the threat can be used against you. How far " +
                "defence of others, reasonable force and citizen detention reach differs by place: that exposure is yours (and your insurer's), so " +
                "price it into the cases you accept.",
            "The caller sets no limits on force" to
                "An alert names an endpoint and a price, never how far force may go. Every use of force is your own act, " +
                "judged on its own and paid for from your bond and insurer.",
        ),
    ),
    ProtocolRuleSection(
        id = "accept",
        badge = "CASE",
        title = "Accepting a case",
        summary = "Seats, ranking, releasing and no-shows.",
        bullets = listOf(
            "Only accept if you can go now" to
                "Accepting commits your bond if you are seated. Never accept just to see the location.",
            "Seats go by rank" to
                "For about 20 seconds after the first accept, seats are ranked: established track record first, then " +
                "arrival time (for responders with a record), then bond. It closes early only once enough established " +
                "responders nearby have accepted. Everyone else stands by, with no bond locked.",
            "Can't make it? Release" to
                "Release your seat before your deadline (your stated arrival time plus the margin) and it goes to the " +
                "best-ranked responder standing by, at no cost. Free up to two releases in twenty cases; past that, a cooldown.",
            "Silent no-show forfeits the bond" to
                "Holding a seat without arriving or releasing forfeits your whole exposure bond for the case.",
        ),
    ),
    ProtocolRuleSection(
        id = "pay",
        badge = "PAY",
        title = "Pots and cancellations",
        summary = "How the caller's locked money pays out.",
        bullets = listOf(
            "Deposit" to
                "The caller's stake against misuse. Back to the caller on honest use; forfeited only on proven misuse. " +
                "Never a responder payout.",
            "Arrival bounty" to
                "Split between documentation and intervention by the caller's ratio, among the units credited for each.",
            "Outcome reward" to
                "Paid only for an outcome achieved against a real threat; withheld otherwise.",
            "Caller cancels" to
                "Free only before anyone accepts. After that, every seat that hasn't released shares the arrival bounty " +
                "equally, moving or not; the reward and deposit go back to the caller.",
        ),
    ),
    ProtocolRuleSection(
        id = "comms",
        badge = "COMMS",
        title = "Scene channel and coordination",
        summary = "Two rooms with different members.",
        bullets = listOf(
            "Tactical scene channel" to
                "Seated units, their devices and the caller. Short safety calls: HOLD, CLEAR, CONTACT, RESOLVED.",
            "Coordination room" to
                "Everyone who accepted, seated or standing by: handoffs, or adding a nearer responder to your unit.",
            "Resolved" to
                "A majority of the seated units actually on scene (by their position tracks) calls it; that starts the " +
                "endpoint clock.",
        ),
    ),
    ProtocolRuleSection(
        id = "vote",
        badge = "VOTE",
        title = "Voting and arbitration",
        summary = "How cases settle.",
        bullets = listOf(
            "Blind attending vote" to
                "Those who attended vote blind on each seat's role (Intervened, Documented, Present, Absent) and on " +
                "whether the outcome was achieved. It settles the case unless a bonded party escalates within 48 hours.",
            "Arbitration" to
                "An escalation sends the whole case to randomly drawn bonded arbitrators, who answer the paper's checklists " +
                "from the footage: 3 at first, then 7, 15, 31, 63… for as long as a party appeals and pays.",
            "Duress PIN" to
                "A caller under duress can enter a PIN that makes the alert look cancelled while it goes on. Never " +
                "stand down on a duress alert.",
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
                    "What responders may do, what they are paid for, and how cases are judged."
                } else {
                    "The non-aggression standard, your objectives, recording, the law, seats, pay and voting."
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
