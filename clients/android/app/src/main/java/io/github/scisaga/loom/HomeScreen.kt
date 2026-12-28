package io.github.scisaga.loom

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.scisaga.loom.enrollment.EnrollmentPhase
import io.github.scisaga.loom.enrollment.EnrollmentStatus
import io.github.scisaga.loom.enrollment.InviteScanner
import io.github.scisaga.loom.profiles.ConnectionProfile
import io.github.scisaga.loom.profiles.ProfileIndex
import io.github.scisaga.loom.route.RouteStatus
import io.github.scisaga.loom.vpn.ConnectionPhase
import io.github.scisaga.loom.vpn.VpnStatus
import java.time.Instant

/** A read-only UI projection. It is never persisted and cannot update client authority. */
internal data class HomeUiState(
    val status: VpnStatus,
    val profiles: ProfileIndex,
    val join: EnrollmentStatus,
    val route: RouteStatus,
    val activeRoute: RouteStatus,
    val notificationsAllowed: Boolean,
    val selectedTab: HomeTab,
    val evidenceTime: Instant? = null,
    val diagnostics: DiagnosticsUiState = DiagnosticsUiState(),
    // Only the visible path rows need to recompose on each local readback.
    val pathTraffic: () -> PathTrafficSnapshot? = { null },
    val scanning: Boolean = false,
    val activePermissionRestorationWarning: Boolean = false,
    val wideWindow: Boolean = false,
    val connectableProfiles: Set<String> = emptySet(),
    val keepScreenOffInbound: Boolean = true,
)

/** User intents emitted by [LoomHomeScreen]; the route owns every side effect. */
internal data class HomeUiActions(
    val onTabSelected: (HomeTab) -> Unit = {},
    val onChooseProfile: () -> Unit = {},
    val onConnect: (String) -> Unit = {},
    val onDisconnect: (String) -> Unit = {},
    val onViewProfile: (String) -> Unit = {},
    val onAddProfile: () -> Unit = {},
    val onRenameProfile: (ConnectionProfile) -> Unit = {},
    val onDeleteProfile: (ConnectionProfile) -> Unit = {},
    val onScanned: (String) -> Unit = {},
    val onCancelScan: () -> Unit = {},
    val onStartScan: () -> Unit = {},
    val onImportFile: (String) -> Unit = {},
    val onRetryEnrollment: (String) -> Unit = {},
    val onRefreshEnrollment: (String) -> Unit = {},
    val onAbandonEnrollment: (String) -> Unit = {},
    val onSelectRoute: (String, String, String) -> Unit = { _, _, _ -> },
    val onRebuildService: (String, String) -> Unit = { _, _ -> },
    val onOpenNotificationSettings: () -> Unit = {},
    val onScreenOffInbound: (Boolean) -> Unit = {},
)

@Composable
internal fun LoomHomeScreen(state: HomeUiState, actions: HomeUiActions = HomeUiActions()) {
    val status = state.status
    val profiles = state.profiles
    val viewedProfile = profiles.viewed
    val activeProfile = profiles.profiles.firstOrNull { it.id == status.activeProfileId }
    val requestedProfile = profiles.profiles.firstOrNull { it.id == status.requestedProfileId }
    val headerProfile = activeProfile ?: requestedProfile ?: viewedProfile
    val hasManagedProfile = state.join.viewDigest.isNotEmpty()
    val connectionScroll = rememberScrollState()
    val configurationScroll = rememberScrollState()
    val diagnosticsScroll = rememberScrollState()
    var trafficScope by rememberSaveable(status.activeProfileId, status.viewDigest, status.phase, state.activeRoute.fixedExits) {
        mutableStateOf("")
    }

    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        bottomBar = {
            if (state.wideWindow) {
                Surface(color = MaterialTheme.colorScheme.surface) {
                    Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) {
                        HomeTabBar(state.selectedTab, actions.onTabSelected, Modifier.width(624.dp))
                    }
                }
            } else {
                HomeTabBar(state.selectedTab, actions.onTabSelected)
            }
        },
    ) { contentPadding ->
        Column(Modifier.fillMaxSize().padding(contentPadding)) {
            LoomHeader(headerProfile?.name.orEmpty(), status)
            if ((viewedProfile != null && state.join.possiblePermissionRestoration) ||
                (activeProfile != null && state.activePermissionRestorationWarning)) {
                val affectedProfiles = buildList {
                    if (viewedProfile != null && state.join.possiblePermissionRestoration) add(viewedProfile)
                    if (state.activePermissionRestorationWarning && activeProfile != null) add(activeProfile)
                }.distinctBy { it.id }.joinToString("、") { it.name }
                Text(
                    "$affectedProfiles：成员变更可能恢复部分权限。已保留原认证记录；请管理员核对并补做遗漏的撤权。",
                    color = MaterialTheme.colorScheme.onSurface,
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 8.dp).testTag("member-permission-warning"),
                    fontSize = 13.sp,
                )
            }
            when (state.selectedTab) {
                HomeTab.CONNECTION -> if (!state.wideWindow && trafficScope in state.activeRoute.fixedExits &&
                    status.phase == ConnectionPhase.CONNECTED && state.activeRoute.running) {
                    PathTrafficPage(trafficScope, state.activeRoute, state.pathTraffic, { trafficScope = "" }, Modifier.weight(1f))
                } else if (state.wideWindow && viewedProfile != null) {
                    TabletConnectionPage(state, actions, activeProfile, connectionScroll, Modifier.weight(1f))
                } else HomePage(
                    title = "连接",
                    subtitle = "连接状态与当前生效路径",
                    scrollState = connectionScroll,
                    modifier = Modifier.weight(1f),
                ) {
                    if (viewedProfile == null) {
                        ProfilesCard(
                            profiles, status, actions.onViewProfile, actions.onAddProfile, { actions.onImportFile("") },
                            actions.onRenameProfile, actions.onDeleteProfile,
                        )
                    } else {
                        ConnectionCard(
                            status = status,
                            viewedProfile = viewedProfile,
                            activeProfile = activeProfile,
                            requestedProfile = requestedProfile,
                            hasManagedProfile = hasManagedProfile,
                            canChoose = profiles.profiles.size > 1,
                            onChoose = actions.onChooseProfile,
                            onConnect = { actions.onConnect(viewedProfile.id) },
                            onDisconnect = { actions.onDisconnect(viewedProfile.id) },
                        )
                        if (!hasManagedProfile) {
                            OutlinedButton(
                                onClick = { actions.onTabSelected(HomeTab.CONFIGURATION) },
                                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag("go-to-enrollment"),
                                shape = LoomButtonShape,
                            ) {
                                Text("前往配置加入网络")
                            }
                        }
                        CurrentPathCard(
                            route = state.activeRoute,
                            running = state.activeRoute.running && status.phase == ConnectionPhase.CONNECTED,
                            profileId = activeProfile?.id.orEmpty(),
                            profileName = activeProfile?.name.orEmpty(),
                            evidenceTime = state.evidenceTime,
                            pathTraffic = state.pathTraffic,
                            onOpenTraffic = { trafficScope = it },
                        )
                    }
                }

                HomeTab.CONFIGURATION -> HomePage(
                    title = "配置",
                    subtitle = if (viewedProfile == null) "扫码或导入加入文件" else enrollmentSummary(state.join),
                    scrollState = configurationScroll,
                    modifier = Modifier.weight(1f),
                ) {
                    ProfilesCard(
                        index = profiles,
                        vpn = status,
                        onView = actions.onViewProfile,
                        onAdd = actions.onAddProfile,
                        onImportNew = { actions.onImportFile("") },
                        onRename = actions.onRenameProfile,
                        onDelete = actions.onDeleteProfile,
                    )
                    ScreenOffInbound(state.keepScreenOffInbound, actions.onScreenOffInbound)
                    if (viewedProfile != null) {
                        val accepted = hasManagedProfile || state.join.phase == EnrollmentPhase.READY
                        val enrollmentCard: @Composable () -> Unit = {
                            EnrollmentCard(
                                profile = viewedProfile,
                                status = state.join,
                                onScan = actions.onStartScan,
                                onImportFile = { actions.onImportFile(viewedProfile.id) },
                                onRetry = { actions.onRetryEnrollment(viewedProfile.id) },
                                onRefresh = { actions.onRefreshEnrollment(viewedProfile.id) },
                                onAbandonPending = { actions.onAbandonEnrollment(viewedProfile.id) },
                            )
                        }
                        if (!accepted) enrollmentCard()
                        ServicePolicyCard(state.route, onRebuild = { serviceID -> actions.onRebuildService(viewedProfile.id, serviceID) }) { serviceID, policyID ->
                            actions.onSelectRoute(viewedProfile.id, serviceID, policyID)
                        }
                        if (state.join.phase == EnrollmentPhase.READY) {
                            JoinedDeviceCard(
                                profile = viewedProfile,
                                status = state.join,
                                onRefresh = { actions.onRefreshEnrollment(viewedProfile.id) },
                                onImportFile = { actions.onImportFile(viewedProfile.id) },
                            )
                        } else if (accepted) {
                            enrollmentCard()
                        }
                        Text(
                            "配置身份、签名运行配置与连接模式均保存在本机受保护存储中。",
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            fontSize = 12.sp,
                        )
                        if (!state.notificationsAllowed) {
                            NotificationPermissionCard(actions.onOpenNotificationSettings)
                        }
                    }
                }

                HomeTab.DIAGNOSTICS -> HomePage(
                    title = "诊断",
                    subtitle = "网络证据、可信上报与本机组件",
                    scrollState = diagnosticsScroll,
                    modifier = Modifier.weight(1f),
                    horizontalPadding = if (state.wideWindow) 32.dp else 22.dp,
                    verticalSpacing = if (state.wideWindow) 16.dp else 8.dp,
                ) {
                    NetworkEvidenceCard(
                        status,
                        if (status.activeProfileId.isNotBlank()) state.activeRoute else state.route,
                        activeProfile?.name ?: viewedProfile?.name ?: "尚无连接配置",
                        status.deviceName.ifBlank { state.join.deviceName },
                        state.diagnostics,
                        state.evidenceTime,
                    )
                }
            }
        }
    }
    if (state.scanning) {
        InviteScanner(onScanned = actions.onScanned, onCancel = actions.onCancelScan)
    }
}

@Composable
private fun ScreenOffInbound(enabled: Boolean, onChange: (Boolean) -> Unit) {
    Surface(shape = RoundedCornerShape(20.dp), color = MaterialTheme.colorScheme.surface) {
        Row(
            modifier = Modifier.fillMaxWidth().testTag("screen-off-inbound")
                .toggleable(enabled, role = Role.Switch, onValueChange = onChange)
                .padding(16.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Column(Modifier.weight(1f).padding(end = 12.dp)) {
                Text("熄屏保持远程访问", style = MaterialTheme.typography.titleMedium)
                Text(
                    "适用于本机所有配置。关闭后，熄屏时不接受新的远程连接，已有连接和配置更新继续。",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    style = MaterialTheme.typography.bodySmall,
                    modifier = Modifier.padding(top = 4.dp),
                )
            }
            Switch(checked = enabled, onCheckedChange = null)
        }
    }
}
