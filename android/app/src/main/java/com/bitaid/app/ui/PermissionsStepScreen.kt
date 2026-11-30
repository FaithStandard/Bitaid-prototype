package com.bitaid.app.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

data class PermissionChecklistState(
    val hasFineLocation: Boolean,
    val hasBackgroundLocation: Boolean,
    val hasNotifications: Boolean,
    val hasMicrophone: Boolean,
    val hasCamera: Boolean,
    val hasBatteryExemption: Boolean,
    val hasFullScreenIntent: Boolean,
    val alarmVolumeZero: Boolean,
    val isXiaomiDevice: Boolean,
)

/**
 * First-run upfront Permissions step (and reusable from Settings / re-checked on duty start),
 * requesting every required permission cleanly in sequence with ✓ / "Fix" per item.
 */
@Composable
fun PermissionsChecklistScreen(
    state: PermissionChecklistState,
    isOnboarding: Boolean,
    onRequestFineLocation: () -> Unit,
    onRequestBackgroundLocation: () -> Unit,
    onRequestNotifications: () -> Unit,
    onRequestMicrophone: () -> Unit,
    onRequestCamera: () -> Unit,
    onRequestBatteryExemption: () -> Unit,
    onOpenFullScreenIntentSettings: () -> Unit,
    onOpenAlertChannelDndSettings: () -> Unit,
    onOpenAppInfo: () -> Unit,
    onBack: (() -> Unit)? = null,
    onContinue: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(BitaidBg)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 20.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        if (onBack != null) {
            TextButton(onClick = onBack) {
                Text("← Back", color = BitaidMuted, fontSize = 14.sp)
            }
        }
        Text(
            text = if (isOnboarding) "Allow permissions" else "Permissions checklist",
            fontSize = 24.sp,
            fontWeight = FontWeight.Bold,
            color = BitaidDark,
        )
        Text(
            text = "Bitaid needs these so alerts can wake your phone, find nearby emergencies, and record evidence.",
            fontSize = 14.sp,
            color = BitaidMuted,
            lineHeight = 20.sp,
        )

        PermissionRow(
            title = "Precise location",
            subtitle = "Finds emergencies within your reach and shares your position when calling for help.",
            granted = state.hasFineLocation,
            onFix = onRequestFineLocation,
        )
        PermissionRow(
            title = "Background location (Allow all the time)",
            subtitle = if (state.hasFineLocation) {
                "Keeps your alert cells accurate while on duty with the screen off."
            } else {
                "Allow Precise location first, then set this to Allow all the time."
            },
            granted = state.hasBackgroundLocation,
            enabled = state.hasFineLocation,
            onFix = onRequestBackgroundLocation,
        )
        PermissionRow(
            title = "Notifications",
            subtitle = "Delivers incoming emergency alarms and ballot reminders.",
            granted = state.hasNotifications,
            onFix = onRequestNotifications,
        )
        PermissionRow(
            title = "Microphone",
            subtitle = "Records caller voice updates and POV evidence audio.",
            granted = state.hasMicrophone,
            onFix = onRequestMicrophone,
        )
        PermissionRow(
            title = "Camera",
            subtitle = "Scans home-node QR codes and records POV documentation.",
            granted = state.hasCamera,
            onFix = onRequestCamera,
        )
        PermissionRow(
            title = "Run with the screen off",
            subtitle = "Exempts Bitaid from battery sleep while you are on duty.",
            granted = state.hasBatteryExemption,
            onFix = onRequestBatteryExemption,
        )
        PermissionRow(
            title = "Full-screen emergency alerts",
            subtitle = "Wakes a locked phone immediately when an alert arrives.",
            granted = state.hasFullScreenIntent,
            onFix = onOpenFullScreenIntentSettings,
        )

        // Optional: Bypass Do Not Disturb for Emergency alerts channel
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
            color = BitaidCard,
            border = BorderStroke(1.dp, BitaidBorder),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("Optional: Bypass Do Not Disturb", fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                    Text(
                        "Lets the Emergency alerts channel ring even when Do Not Disturb is on.",
                        fontSize = 12.sp,
                        color = BitaidMuted,
                    )
                }
                OutlinedButton(
                    onClick = onOpenAlertChannelDndSettings,
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.dp, BitaidBorder),
                ) {
                    Text("Open", fontSize = 12.sp, color = BitaidDark)
                }
            }
        }

        if (state.alarmVolumeZero) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                color = BitaidOrange.copy(alpha = 0.14f),
                border = BorderStroke(1.dp, BitaidOrange),
            ) {
                Text(
                    text = "Your phone's Alarm volume is currently 0. Raise Alarm volume so emergency alerts can be heard in silent mode.",
                    fontSize = 12.sp,
                    color = BitaidDark,
                    modifier = Modifier.padding(12.dp),
                )
            }
        }

        if (state.isXiaomiDevice) {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(14.dp),
                color = BitaidCard,
                border = BorderStroke(1.dp, BitaidBorder),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 14.dp, vertical = 12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text("MIUI / Redmi background pop-ups", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                        Text(
                            "Enable Autostart and \"Display pop-up windows while running in the background\" so locked-screen alarms open reliably.",
                            fontSize = 11.sp,
                            color = BitaidMuted,
                        )
                    }
                    OutlinedButton(
                        onClick = onOpenAppInfo,
                        shape = RoundedCornerShape(10.dp),
                        border = BorderStroke(1.dp, BitaidBorder),
                    ) {
                        Text("Settings", fontSize = 12.sp, color = BitaidDark)
                    }
                }
            }
        }

        Spacer(Modifier.height(6.dp))
        Button(
            onClick = onContinue,
            modifier = Modifier
                .fillMaxWidth()
                .height(52.dp),
            shape = RoundedCornerShape(14.dp),
            colors = ButtonDefaults.buttonColors(containerColor = BitaidOrange, contentColor = Color(0xFF19191C)),
        ) {
            Text(
                text = if (isOnboarding) "Continue" else "Done",
                fontSize = 16.sp,
                fontWeight = FontWeight.Bold,
            )
        }
    }
}

@Composable
private fun PermissionRow(
    title: String,
    subtitle: String,
    granted: Boolean,
    enabled: Boolean = true,
    onFix: () -> Unit,
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(14.dp),
        color = BitaidCard,
        border = BorderStroke(1.dp, if (granted) BitaidGreen.copy(alpha = 0.45f) else BitaidBorder),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(title, fontSize = 14.sp, fontWeight = FontWeight.SemiBold, color = BitaidDark)
                Text(subtitle, fontSize = 12.sp, color = BitaidMuted)
            }
            if (granted) {
                Text("✓", fontSize = 18.sp, fontWeight = FontWeight.Bold, color = BitaidGreen)
            } else {
                OutlinedButton(
                    onClick = onFix,
                    enabled = enabled,
                    shape = RoundedCornerShape(10.dp),
                    border = BorderStroke(1.5.dp, if (enabled) BitaidOrange else BitaidBorder),
                ) {
                    Text("Fix", fontSize = 12.sp, fontWeight = FontWeight.Bold, color = if (enabled) BitaidOrange else BitaidMuted)
                }
            }
        }
    }
}
