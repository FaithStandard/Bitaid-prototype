package com.bitaid.app.ui

import android.graphics.BitmapFactory
import android.util.Base64
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.bitaid.app.AppSnapshot
import com.bitaid.app.NativeBridge
import com.bitaid.app.SceneStillMsg
import com.bitaid.app.SceneVoiceRecorder
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private sealed class ChatItem(val atMs: Long) {
    class TextBubble(
        val senderLabel: String,
        val isMe: Boolean,
        val text: String,
        val isAlert: Boolean = false,
        atMs: Long,
    ) : ChatItem(atMs)

    class SystemLine(
        val text: String,
        val isDanger: Boolean = false,
        atMs: Long,
    ) : ChatItem(atMs)

    class PhotoBubble(
        val senderLabel: String,
        val isMe: Boolean,
        val still: SceneStillMsg,
        atMs: Long,
    ) : ChatItem(atMs)

    class VoiceBubble(
        val senderLabel: String,
        val isMe: Boolean,
        val secs: Int,
        val audioB64: String,
        atMs: Long,
    ) : ChatItem(atMs)
}

private val TACTICAL_CALL_KINDS = setOf(
    "hold", "clear", "contact", "challenge", "bang", "taser", "shots", "assign", "resolved", "pos",
)

private fun formatChatTime(atMs: Long): String {
    if (atMs <= 0L) return ""
    return runCatching {
        SimpleDateFormat("HH:mm", Locale.getDefault()).format(Date(atMs))
    }.getOrDefault("")
}

private fun senderRoleLabel(sender: String, myPubkeyHex: String, isStandbyRoom: Boolean): String {
    if (sender.isBlank()) return "System"
    if (myPubkeyHex.isNotBlank() && sender.equals(myPubkeyHex, ignoreCase = true)) return "You"
    val prefix = if (isStandbyRoom) "Unit" else "Seat"
    return "$prefix ${sender.take(6)}"
}

/**
 * Responder Connect tab: messaging-app bubble layout for both encrypted case rooms:
 *   1. Seats & Caller (tactical scene channel: seated units, UnitMembers, and caller ONLY)
 *   2. All Accepted (coordination room: seated + standby responders)
 */
@Composable
internal fun ConnectScreenBody(
    snap: AppSnapshot,
    myPubkeyHex: String = "",
    onGoToEmergency: () -> Unit,
) {
    val ctx = LocalContext.current
    val activeCaseId = snap.location?.caseId ?: snap.activeOffer?.caseId ?: snap.alert?.caseId
    val isStandby = snap.seatStatus == "standby"
    var selectedRoom by remember(activeCaseId, isStandby) {
        mutableStateOf(if (isStandby) "all" else "scene")
    }
    var sceneDraft by remember { mutableStateOf("") }
    var coordDraft by remember { mutableStateOf("") }
    var recordingVoice by remember { mutableStateOf(false) }
    var zoomStill by remember { mutableStateOf<SceneStillMsg?>(null) }

    val sceneTotal = snap.sceneMessages.size + snap.sceneStills.size + snap.sceneVoices.size + snap.callerUpdates.size
    val allTotal = snap.coordMessages.size
    var seenSceneCount by remember(activeCaseId) { mutableIntStateOf(0) }
    var seenAllCount by remember(activeCaseId) { mutableIntStateOf(0) }
    LaunchedEffect(selectedRoom, sceneTotal, allTotal) {
        if (selectedRoom == "scene") seenSceneCount = sceneTotal
        if (selectedRoom == "all") seenAllCount = allTotal
    }
    val unreadScene = (sceneTotal - seenSceneCount).coerceAtLeast(0)
    val unreadAll = (allTotal - seenAllCount).coerceAtLeast(0)

    // Full-screen photo zoom dialog
    zoomStill?.let { st ->
        val bmp = remember(st.sha256, st.jpegB64) {
            runCatching {
                val bytes = Base64.decode(st.jpegB64, Base64.DEFAULT)
                BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
            }.getOrNull()
        }
        AlertDialog(
            onDismissRequest = { zoomStill = null },
            title = { Text("Scene photo (${st.camera})", fontSize = 15.sp, fontWeight = FontWeight.Bold) },
            text = {
                if (bmp != null) {
                    Image(
                        bitmap = bmp.asImageBitmap(),
                        contentDescription = "Scene photo",
                        contentScale = ContentScale.Fit,
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = 380.dp)
                            .clip(RoundedCornerShape(12.dp)),
                    )
                } else {
                    Text("Unable to decode image.", color = BitaidMuted)
                }
            },
            confirmButton = {
                TextButton(onClick = { zoomStill = null }) {
                    Text("Close", fontWeight = FontWeight.Bold, color = BitaidDark)
                }
            },
        )
    }

    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        // Room header
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = if (selectedRoom == "scene") "Seats & Caller" else "All Accepted",
                    fontSize = 20.sp,
                    fontWeight = FontWeight.Bold,
                    color = BitaidDark,
                )
                Text(
                    text = if (activeCaseId != null) {
                        val sub = if (selectedRoom == "scene") "Tactical scene · seated + caller" else "Coordination · seated + standby"
                        "Case ${activeCaseId.take(8)} · $sub"
                    } else {
                        "Encrypted case chat rooms appear here when you join a case"
                    },
                    fontSize = 12.sp,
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

        // Room selector tabs with unread badges
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            RoomSelectorPill(
                title = "Seats & Caller",
                subtitle = "Tactical scene",
                badgeCount = if (selectedRoom == "scene") 0 else unreadScene,
                selected = selectedRoom == "scene",
                modifier = Modifier.weight(1f),
                onClick = { selectedRoom = "scene" },
            )
            RoomSelectorPill(
                title = "All Accepted",
                subtitle = "Seated + standby",
                badgeCount = if (selectedRoom == "all") 0 else unreadAll,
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
                return
            }

            // Prominent shared callback card (off-Tor opt-in)
            if (!snap.sceneCallbackNumber.isNullOrBlank()) {
                val num = snap.sceneCallbackNumber.trim()
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                    color = BitaidGreen.copy(alpha = 0.08f),
                    border = BorderStroke(1.5.dp, BitaidGreen),
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Caller callback (off-Tor)", fontSize = 11.sp, color = BitaidMuted)
                            Text(num, fontSize = 15.sp, fontWeight = FontWeight.Bold, color = BitaidDark)
                        }
                        Button(
                            onClick = {
                                val intent = android.content.Intent(
                                    android.content.Intent.ACTION_DIAL,
                                    android.net.Uri.parse("tel:${android.net.Uri.encode(num)}"),
                                )
                                runCatching { ctx.startActivity(intent) }
                            },
                            shape = RoundedCornerShape(12.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = BitaidGreen, contentColor = Color.White),
                        ) {
                            Text("📞 Call caller", fontSize = 13.sp, fontWeight = FontWeight.Bold)
                        }
                    }
                }
            }

            // Build unified chronological scene timeline (newest at bottom)
            val sceneItems = remember(
                snap.callerUpdates,
                snap.sceneMessages,
                snap.sceneStills,
                snap.sceneVoices,
                myPubkeyHex,
            ) {
                val list = mutableListOf<ChatItem>()
                snap.callerUpdates.forEachIndexed { idx, upd ->
                    val isDuress = upd.startsWith("DURESS:")
                    list.add(
                        ChatItem.TextBubble(
                            senderLabel = "Caller",
                            isMe = false,
                            text = upd,
                            isAlert = isDuress,
                            atMs = idx.toLong() + 1L,
                        ),
                    )
                }
                snap.sceneMessages.forEach { msg ->
                    val k = msg.kind.lowercase()
                    if (k == "pos") return@forEach
                    val isMe = myPubkeyHex.isNotBlank() && msg.sender.equals(myPubkeyHex, ignoreCase = true)
                    val who = senderRoleLabel(msg.sender, myPubkeyHex, isStandbyRoom = false)
                    if (k in TACTICAL_CALL_KINDS) {
                        val isDanger = k == "hold" || k == "challenge" || k == "shots"
                        val timeStr = formatChatTime(msg.atMs)
                        val prefix = if (timeStr.isNotEmpty()) "$timeStr · " else ""
                        list.add(
                            ChatItem.SystemLine(
                                text = "$prefix$who called ${k.uppercase()}",
                                isDanger = isDanger,
                                atMs = msg.atMs,
                            ),
                        )
                    } else {
                        val cleanBody = msg.body.removePrefix("${msg.kind}: ").trim().ifEmpty { msg.body }
                        list.add(
                            ChatItem.TextBubble(
                                senderLabel = who,
                                isMe = isMe,
                                text = cleanBody,
                                atMs = msg.atMs,
                            ),
                        )
                    }
                }
                snap.sceneStills.forEach { st ->
                    val isMe = myPubkeyHex.isNotBlank() && st.sender.equals(myPubkeyHex, ignoreCase = true)
                    list.add(
                        ChatItem.PhotoBubble(
                            senderLabel = if (isMe) "You" else "Caller / ${st.sender.take(6)}",
                            isMe = isMe,
                            still = st,
                            atMs = st.atSecs * 1000L,
                        ),
                    )
                }
                snap.sceneVoices.forEach { v ->
                    val isMe = myPubkeyHex.isNotBlank() && v.sender.equals(myPubkeyHex, ignoreCase = true)
                    list.add(
                        ChatItem.VoiceBubble(
                            senderLabel = senderRoleLabel(v.sender, myPubkeyHex, isStandbyRoom = false),
                            isMe = isMe,
                            secs = v.secs,
                            audioB64 = v.audioB64,
                            atMs = v.atMs,
                        ),
                    )
                }
                list.sortedBy { it.atMs }
            }

            // Messaging-app chat container: scrollable bubbles (newest at bottom) + compact tactical strip + fixed input bar
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(18.dp),
                color = BitaidCard,
                border = BorderStroke(1.dp, BitaidBorder),
            ) {
                Column {
                    ChatThreadBox(
                        items = sceneItems,
                        emptyText = "No messages yet in Seats & Caller. Photos, voice clips, and updates appear here.",
                        onZoomPhoto = { zoomStill = it },
                        onPlayVoice = { b64 -> SceneVoiceRecorder.playBase64(ctx, b64) },
                    )
                    HorizontalDivider(color = BitaidBorder)
                    // Compact tactical call strip directly above the input bar (responders only)
                    if (snap.callerActiveCase == null) {
                        Box(modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)) {
                            TacticalCallStrip(caseId = activeCaseId)
                        }
                        HorizontalDivider(color = BitaidBorder)
                    }
                    // Fixed bottom input bar: PTT voice + text + Send
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 10.dp, vertical = 8.dp),
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Button(
                            onClick = {
                                if (!recordingVoice) {
                                    if (SceneVoiceRecorder.start(ctx)) recordingVoice = true
                                } else {
                                    recordingVoice = false
                                    SceneVoiceRecorder.stopAndSend(activeCaseId)
                                }
                            },
                            shape = RoundedCornerShape(12.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = if (recordingVoice) BitaidRed else BitaidOrange,
                                contentColor = if (recordingVoice) Color.White else BitaidAlwaysDark,
                            ),
                        ) {
                            Text(if (recordingVoice) "⏹" else "🎙", fontSize = 14.sp)
                        }
                        OutlinedTextField(
                            value = sceneDraft,
                            onValueChange = { if (it.length <= 260) sceneDraft = it },
                            modifier = Modifier.weight(1f),
                            singleLine = true,
                            placeholder = { Text("Message Seats & Caller…", fontSize = 12.sp) },
                        )
                        Button(
                            onClick = {
                                val trimmed = sceneDraft.trim()
                                if (trimmed.isNotEmpty()) {
                                    NativeBridge.sendSceneCall(activeCaseId, "chat", trimmed)
                                    sceneDraft = ""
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
        } else {
            // All Accepted: Coordination room (same messaging-app layout)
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

            val coordItems = remember(snap.coordMessages, myPubkeyHex) {
                snap.coordMessages.map { msg ->
                    val isMe = myPubkeyHex.isNotBlank() && msg.sender.equals(myPubkeyHex, ignoreCase = true)
                    ChatItem.TextBubble(
                        senderLabel = senderRoleLabel(msg.sender, myPubkeyHex, isStandbyRoom = true),
                        isMe = isMe,
                        text = msg.text,
                        atMs = msg.atMs,
                    )
                }
            }

            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(18.dp),
                color = BitaidCard,
                border = BorderStroke(1.dp, BitaidBorder),
            ) {
                Column {
                    ChatThreadBox(
                        items = coordItems,
                        emptyText = "Coordinate seat handoffs or UnitMember sub-hires here (280 chars max, hashed to BCAEN).",
                        onZoomPhoto = {},
                        onPlayVoice = {},
                    )
                    HorizontalDivider(color = BitaidBorder)
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 10.dp, vertical = 8.dp),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        OutlinedTextField(
                            value = coordDraft,
                            onValueChange = { if (it.length <= 280) coordDraft = it },
                            modifier = Modifier.weight(1f),
                            singleLine = true,
                            placeholder = { Text("Message All Accepted (${coordDraft.length}/280)", fontSize = 12.sp) },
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
private fun ChatThreadBox(
    items: List<ChatItem>,
    emptyText: String,
    onZoomPhoto: (SceneStillMsg) -> Unit,
    onPlayVoice: (String) -> Unit,
) {
    val scroll = rememberScrollState()
    LaunchedEffect(items.size) {
        if (items.isNotEmpty()) {
            scroll.animateScrollTo(scroll.maxValue)
        }
    }
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .height(340.dp)
            .background(BitaidBg.copy(alpha = 0.55f)),
    ) {
        if (items.isEmpty()) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(340.dp)
                    .padding(24.dp),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = emptyText,
                    fontSize = 13.sp,
                    color = BitaidMuted,
                    textAlign = TextAlign.Center,
                )
            }
        } else {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(scroll)
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                items.forEach { item ->
                    when (item) {
                        is ChatItem.SystemLine -> {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.Center,
                            ) {
                                Surface(
                                    shape = RoundedCornerShape(99.dp),
                                    color = if (item.isDanger) BitaidRed.copy(alpha = 0.12f) else BitaidSubtleFill,
                                ) {
                                    Text(
                                        text = item.text,
                                        fontSize = 11.sp,
                                        fontWeight = if (item.isDanger) FontWeight.Bold else FontWeight.Medium,
                                        color = if (item.isDanger) BitaidRed else BitaidMuted,
                                        modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp),
                                    )
                                }
                            }
                        }
                        is ChatItem.TextBubble -> {
                            val align = if (item.isMe) Arrangement.End else Arrangement.Start
                            val bg = when {
                                item.isAlert -> BitaidRed.copy(alpha = 0.14f)
                                item.isMe -> BitaidOrange.copy(alpha = 0.16f)
                                else -> BitaidCard
                            }
                            val border = when {
                                item.isAlert -> BitaidRed
                                item.isMe -> BitaidOrange.copy(alpha = 0.45f)
                                else -> BitaidBorder
                            }
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = align) {
                                Surface(
                                    modifier = Modifier.widthIn(max = 280.dp),
                                    shape = RoundedCornerShape(
                                        topStart = 14.dp,
                                        topEnd = 14.dp,
                                        bottomStart = if (item.isMe) 14.dp else 4.dp,
                                        bottomEnd = if (item.isMe) 4.dp else 14.dp,
                                    ),
                                    color = bg,
                                    border = BorderStroke(1.dp, border),
                                ) {
                                    Column(
                                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                                        verticalArrangement = Arrangement.spacedBy(2.dp),
                                    ) {
                                        Row(
                                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                                            verticalAlignment = Alignment.CenterVertically,
                                        ) {
                                            Text(
                                                text = item.senderLabel,
                                                fontSize = 11.sp,
                                                fontWeight = FontWeight.Bold,
                                                color = if (item.isAlert) BitaidRed else BitaidOrange,
                                            )
                                            val t = formatChatTime(item.atMs)
                                            if (t.isNotEmpty()) {
                                                Text(t, fontSize = 10.sp, color = BitaidMuted)
                                            }
                                        }
                                        Text(
                                            text = item.text,
                                            fontSize = 13.sp,
                                            fontWeight = if (item.isAlert) FontWeight.Bold else FontWeight.Normal,
                                            color = if (item.isAlert) BitaidRed else BitaidDark,
                                        )
                                    }
                                }
                            }
                        }
                        is ChatItem.PhotoBubble -> {
                            val align = if (item.isMe) Arrangement.End else Arrangement.Start
                            val bmp = remember(item.still.sha256, item.still.jpegB64) {
                                runCatching {
                                    val bytes = Base64.decode(item.still.jpegB64, Base64.DEFAULT)
                                    BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
                                }.getOrNull()
                            }
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = align) {
                                Surface(
                                    modifier = Modifier
                                        .widthIn(max = 230.dp)
                                        .clickable { onZoomPhoto(item.still) },
                                    shape = RoundedCornerShape(14.dp),
                                    color = if (item.isMe) BitaidOrange.copy(alpha = 0.16f) else BitaidCard,
                                    border = BorderStroke(1.dp, BitaidBorder),
                                ) {
                                    Column(
                                        modifier = Modifier.padding(8.dp),
                                        verticalArrangement = Arrangement.spacedBy(4.dp),
                                    ) {
                                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            Text(item.senderLabel, fontSize = 11.sp, fontWeight = FontWeight.Bold, color = BitaidOrange)
                                            Text(formatChatTime(item.atMs), fontSize = 10.sp, color = BitaidMuted)
                                        }
                                        if (bmp != null) {
                                            Image(
                                                bitmap = bmp.asImageBitmap(),
                                                contentDescription = "Inline scene photo",
                                                contentScale = ContentScale.Crop,
                                                modifier = Modifier
                                                    .fillMaxWidth()
                                                    .height(140.dp)
                                                    .clip(RoundedCornerShape(10.dp)),
                                            )
                                        }
                                        Text("📷 Photo (${item.still.camera}) · tap to zoom", fontSize = 11.sp, color = BitaidMuted)
                                    }
                                }
                            }
                        }
                        is ChatItem.VoiceBubble -> {
                            val align = if (item.isMe) Arrangement.End else Arrangement.Start
                            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = align) {
                                Surface(
                                    modifier = Modifier
                                        .widthIn(max = 240.dp)
                                        .clickable { onPlayVoice(item.audioB64) },
                                    shape = RoundedCornerShape(14.dp),
                                    color = if (item.isMe) BitaidOrange.copy(alpha = 0.16f) else BitaidCard,
                                    border = BorderStroke(1.dp, BitaidOrange.copy(alpha = 0.6f)),
                                ) {
                                    Column(
                                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                                        verticalArrangement = Arrangement.spacedBy(4.dp),
                                    ) {
                                        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                            Text(item.senderLabel, fontSize = 11.sp, fontWeight = FontWeight.Bold, color = BitaidOrange)
                                            Text(formatChatTime(item.atMs), fontSize = 10.sp, color = BitaidMuted)
                                        }
                                        Text(
                                            text = "▶ Voice note (${item.secs}s) · tap to play",
                                            fontSize = 13.sp,
                                            fontWeight = FontWeight.SemiBold,
                                            color = BitaidDark,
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
}

@Composable
private fun RoomSelectorPill(
    title: String,
    subtitle: String,
    badgeCount: Int,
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
            if (badgeCount > 0) {
                Box(
                    modifier = Modifier
                        .size(22.dp)
                        .clip(CircleShape)
                        .background(BitaidOrange),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = if (badgeCount > 99) "99" else "$badgeCount",
                        fontSize = 10.sp,
                        fontWeight = FontWeight.Bold,
                        color = Color.White,
                    )
                }
            }
        }
    }
}
