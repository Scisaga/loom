package io.github.scisaga.loom

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.scisaga.loom.profiles.ConnectionProfile
import io.github.scisaga.loom.vpn.ConnectionPhase
import io.github.scisaga.loom.vpn.WAITING_FOR_NETWORK

@Composable
internal fun TabletConnectionPage(
    state: HomeUiState,
    actions: HomeUiActions,
    activeProfile: ConnectionProfile?,
    scrollState: ScrollState,
    modifier: Modifier,
) {
    BoxWithConstraints(modifier.fillMaxWidth()) {
        val profileListMaxHeight = maxHeight
        Column(
            Modifier.fillMaxWidth().testTag("tablet-connection-page").verticalScroll(scrollState)
                .padding(start = 22.dp, end = 22.dp, top = 10.dp, bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            Text("连接", color = MaterialTheme.colorScheme.onSurface, fontSize = 26.sp, fontWeight = FontWeight.Bold)
            Row(
                Modifier.fillMaxWidth().testTag("tablet-connections"),
                horizontalArrangement = Arrangement.spacedBy(24.dp),
            ) {
                TabletProfileList(state, actions, Modifier.width(256.dp).heightIn(max = profileListMaxHeight))
                CurrentPathCard(
                    route = state.activeRoute,
                    running = activeProfile != null && state.activeRoute.running,
                    profileId = activeProfile?.id.orEmpty(),
                    profileName = activeProfile?.name.orEmpty(),
                    evidenceTime = state.evidenceTime,
                    pathTraffic = state.pathTraffic,
                    modifier = Modifier.weight(1f),
                )
            }
        }
    }
}

@Composable
private fun TabletProfileList(state: HomeUiState, actions: HomeUiActions, modifier: Modifier) {
    val status = state.status
    val stopping = status.phase == ConnectionPhase.STOPPING
    val starting = status.phase == ConnectionPhase.STARTING ||
        status.phase == ConnectionPhase.CONNECTED && status.requestedProfileId.isNotEmpty() &&
        status.requestedProfileId != status.activeProfileId
    Card(modifier.testTag("tablet-profile-list"), shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface)) {
        Column(Modifier.padding(vertical = 16.dp)) {
            Text("连接配置", color = MaterialTheme.colorScheme.onSurface, fontSize = 20.sp, fontWeight = FontWeight.Bold,
                modifier = Modifier.padding(start = 16.dp, end = 16.dp, bottom = 12.dp))
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            Column(Modifier.weight(1f, fill = false).verticalScroll(rememberScrollState())) {
                state.profiles.profiles.forEachIndexed { index, profile ->
                    if (index > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    val active = status.activeProfileId == profile.id
                    val pending = starting && status.requestedProfileId == profile.id
                    val failed = status.phase == ConnectionPhase.ERROR && status.requestedProfileId == profile.id
                    val ready = profile.id in state.connectableProfiles ||
                        profile.id == state.profiles.viewedProfileId && state.join.viewDigest.isNotEmpty()
                    val label = when {
                        stopping && (active || status.requestedProfileId == profile.id) -> "正在断开"
                        pending && status.detail == WAITING_FOR_NETWORK -> WAITING_FOR_NETWORK
                        pending -> if (status.activeProfileId.isNotEmpty() && !active) "正在切换" else "正在连接"
                        active && status.alwaysOn -> "由系统保持连接"
                        active -> "当前连接"
                        failed -> "连接失败"
                        ready -> "未连接"
                        else -> "尚未加入"
                    }
                    Row(Modifier.fillMaxWidth().heightIn(min = 52.dp).padding(horizontal = 16.dp, vertical = 4.dp),
                        verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f).padding(end = 8.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(profile.name, color = MaterialTheme.colorScheme.onSurface, fontWeight = FontWeight.SemiBold, fontSize = 16.sp)
                            Text(label, color = if (active) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
                            if (failed && status.detail.isNotBlank()) {
                                Text(status.detail, color = MaterialTheme.colorScheme.error, fontSize = 12.sp)
                            }
                        }
                        Switch(
                            checked = active,
                            onCheckedChange = {
                                if (active || pending) actions.onDisconnect(profile.id) else actions.onConnect(profile.id)
                            },
                            enabled = !stopping && when {
                                pending -> !status.alwaysOn
                                active -> !starting && !status.alwaysOn
                                else -> ready
                            },
                            modifier = Modifier.testTag("tablet-switch-${profile.id}").semantics {
                                contentDescription = profile.name
                                stateDescription = if (pending && !status.alwaysOn && !stopping) "$label，可取消" else label
                            },
                            thumbContent = if (pending) {
                                { PendingConnection() }
                            } else null,
                            colors = SwitchDefaults.colors(
                                checkedTrackColor = MaterialTheme.colorScheme.primary,
                                checkedThumbColor = MaterialTheme.colorScheme.onPrimary,
                                uncheckedTrackColor = MaterialTheme.colorScheme.surfaceContainerHighest,
                                uncheckedBorderColor = MaterialTheme.colorScheme.outline,
                                uncheckedThumbColor = MaterialTheme.colorScheme.onSurfaceVariant,
                            ),
                        )
                    }
                }
            }
        }
    }
}

// The adjacent label and switch semantics carry the real pending state.
// A clock keeps the thumb visible without drawing a frame for every tick.
@Composable
private fun PendingConnection() {
    val color = MaterialTheme.colorScheme.secondary
    Canvas(Modifier.size(14.dp)) {
        val stroke = 1.5.dp.toPx()
        drawCircle(color, size.minDimension / 2 - stroke / 2, style = Stroke(stroke))
        drawLine(color, center, center - Offset(0f, 3.dp.toPx()), stroke, StrokeCap.Round)
        drawLine(color, center, center + Offset(2.dp.toPx(), 1.dp.toPx()), stroke, StrokeCap.Round)
    }
}
