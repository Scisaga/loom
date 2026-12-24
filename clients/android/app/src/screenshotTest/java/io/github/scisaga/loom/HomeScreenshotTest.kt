package io.github.scisaga.loom

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import com.android.tools.screenshot.PreviewTest
import io.github.scisaga.loom.enrollment.EnrollmentPhase
import io.github.scisaga.loom.enrollment.EnrollmentStatus
import io.github.scisaga.loom.profiles.ConnectionProfile
import io.github.scisaga.loom.profiles.ProfileIndex
import io.github.scisaga.loom.route.ServicePolicyOption
import io.github.scisaga.loom.route.ServicePolicyStatus
import io.github.scisaga.loom.route.RouteBusinessStatus
import io.github.scisaga.loom.route.RoutePathStatus
import io.github.scisaga.loom.route.RouteStatus
import io.github.scisaga.loom.vpn.ConnectionPhase
import io.github.scisaga.loom.vpn.VpnStatus
import java.time.Instant

private const val secondProfileID = "00112233445566778899aabbccddeeff"

private val singleProfile = ProfileIndex(
    profiles = listOf(ConnectionProfile("primary", "Loom 演示网络")),
    viewedProfileId = "primary",
)

private val multipleProfiles = ProfileIndex(
    profiles = listOf(
        ConnectionProfile("primary", "Loom 演示网络"),
        ConnectionProfile(secondProfileID, "Loom 备用网络"),
    ),
    viewedProfileId = "primary",
)

private val demoPaths = listOf(
    RoutePathStatus(
        service = "demo-web",
        candidate = "demo-candidate-direct",
        serverChain = listOf("demo-cn", "demo-exit"),
        finalExit = "demo-exit",
        state = "available",
        updatedAt = "2026-01-02T03:04:05Z",
    ),
    RoutePathStatus(
        service = "demo-api",
        candidate = "demo-candidate-fallback",
        serverChain = listOf("demo-exit"),
        finalExit = "demo-exit",
        state = "unknown",
        updatedAt = "2026-01-02T03:04:06Z",
    ),
)

private val readyEnrollment = EnrollmentStatus(
    phase = EnrollmentPhase.READY,
    detail = "认证配置已验证",
    nodeID = "demo-node",
    deviceName = "demo-phone",
    viewDigest = "demo-certified-lkg",
)

private val connectedStatus = VpnStatus(
    phase = ConnectionPhase.CONNECTED,
    detail = "已通过认证候选建立连接",
    requestedProfileId = "primary",
    activeProfileId = "primary",
    deviceName = "demo-phone",
    viewDigest = "demo-certified-lkg",
    dnsProbe = "成功",
    httpsProbe = "成功",
    trustedReport = "已签名上报",
)

private val connectedRoute = RouteStatus(
    available = true,
    services = listOf(
        ServicePolicyStatus("demo-web", "国内站点", "demo-web-policy", listOf(ServicePolicyOption("demo-web-policy", "最优出口"))),
        ServicePolicyStatus("demo-api", "境外 API", "demo-api-fixed", listOf(ServicePolicyOption("demo-api-fixed", "固定德国出口"), ServicePolicyOption("demo-api-auto", "境外最优"))),
    ),
    detail = "服务策略已保存 · 当前 selector 已回读",
    observationDetail = "真实 DNS 与 HTTPS 业务成功",
    currentPaths = demoPaths,
    businessEvidence = listOf(
        RouteBusinessStatus("service:demo-web", "https://web.example/", "demo-candidate-direct", "demo-network", "available",
            "2030-01-01T00:00:00Z", "2030-01-01T00:10:00Z", 123, true),
        RouteBusinessStatus("service:demo-api", "https://api.example/", "demo-candidate-fallback", "demo-network"),
    ),
    running = true,
)

private fun homeState(
    tab: HomeTab,
    status: VpnStatus = VpnStatus(),
    profiles: ProfileIndex = singleProfile,
    join: EnrollmentStatus = EnrollmentStatus(
        phase = EnrollmentPhase.NOT_JOINED,
        detail = "尚未导入一次性加入邀请",
    ),
    route: RouteStatus = RouteStatus(),
    activeRoute: RouteStatus = route,
    notificationsAllowed: Boolean = true,
): HomeUiState = HomeUiState(
    status = status,
    profiles = profiles,
    join = join,
    route = route,
    activeRoute = activeRoute,
    notificationsAllowed = notificationsAllowed,
    selectedTab = tab,
    evidenceTime = Instant.parse("2030-01-01T00:00:20Z"),
)

@PreviewTest
@Preview(name = "connection-disconnected-unjoined", widthDp = 412, heightDp = 915, locale = "zh-rCN", fontScale = 1.0f)
@Composable
fun connectionDisconnectedUnjoined() {
    LoomTheme { LoomHomeScreen(homeState(HomeTab.CONNECTION)) }
}

@PreviewTest
@Preview(name = "connection-connected-auto", widthDp = 412, heightDp = 915, locale = "zh-rCN", fontScale = 1.0f)
@Composable
fun connectionConnectedAuto() {
    LoomTheme {
        LoomHomeScreen(
            homeState(
                tab = HomeTab.CONNECTION,
                status = connectedStatus,
                profiles = multipleProfiles,
                join = readyEnrollment,
                route = connectedRoute,
                activeRoute = connectedRoute,
            ),
        )
    }
}

@PreviewTest
@Preview(name = "connection-fixed-paths", widthDp = 412, heightDp = 915, locale = "zh-rCN", fontScale = 1.0f)
@Composable
fun connectionFixedPaths() {
    FixedExitConnection(wide = false)
}

@PreviewTest
@Preview(name = "connection-fixed-paths-tablet", widthDp = 1280, heightDp = 800, locale = "zh-rCN", fontScale = 1.0f)
@Composable
fun connectionFixedPathsTablet() {
    FixedExitConnection(wide = true)
}

@Composable
private fun FixedExitConnection(wide: Boolean) {
    val domestic = "internet:demo-web"
    val international = "internet:demo-api"
    val exit = "demo-intl-exit"
    val policy = "demo-api-fixed"
    val route = connectedRoute.copy(
        services = connectedRoute.services.map { it.copy(scopedInternet = true) },
        fixedExits = mapOf(domestic to "demo-exit", international to exit),
        currentPaths = listOf(
            demoPaths[0].copy(service = domestic, serverChain = listOf("demo-exit")),
            demoPaths[1].copy(service = international, serverChain = listOf(exit), finalExit = exit),
        ),
    )
    val traffic = PathTrafficSnapshot(
        at = Instant.parse("2030-01-01T00:00:20Z"),
        paths = listOf(
            ObservedPathTraffic("demo-api", policy, exit, listOf(exit), "WG", 19_293_798uL, 696_320uL, 0uL, 1),
            ObservedPathTraffic("demo-api", policy, exit, listOf("demo-relay-a", exit), "Hy2", 11_219_763uL, 430_080uL, 65_536uL, 1),
            ObservedPathTraffic("demo-api", policy, exit, listOf("demo-relay-b", exit), "WG", 6_501_171uL, 163_840uL, 0uL, 1),
            ObservedPathTraffic("demo-api", policy, exit, listOf("demo-relay-c", exit), "Hy2", 3_984_589uL, 90_112uL, 16_384uL, 1),
        ),
    )
    val profiles = if (wide) multipleProfiles else singleProfile
    val state = homeState(HomeTab.CONNECTION, status = connectedStatus, profiles = profiles,
        join = readyEnrollment, route = route).copy(
        wideWindow = wide,
        pathTraffic = { traffic },
        connectableProfiles = profiles.profiles.map(ConnectionProfile::id).toSet(),
    )
    LoomTheme { LoomHomeScreen(state) }
}

@PreviewTest
@Preview(name = "connection-error", widthDp = 412, heightDp = 915, locale = "zh-rCN", fontScale = 1.0f)
@Composable
fun connectionError() {
    LoomTheme {
        LoomHomeScreen(
            homeState(
                tab = HomeTab.CONNECTION,
                status = VpnStatus(
                    phase = ConnectionPhase.ERROR,
                    detail = "VPN 启动失败；认证配置仍保留",
                    requestedProfileId = "primary",
                    deviceName = "demo-phone",
                ),
                join = readyEnrollment,
                route = connectedRoute.copy(running = false, blocked = true, detail = "当前没有可用候选"),
            ),
        )
    }
}

@PreviewTest
@Preview(name = "connection-business-failed", widthDp = 412, heightDp = 915, locale = "zh-rCN", fontScale = 1.0f)
@Composable
fun connectionBusinessFailed() {
    LoomTheme {
        val route = connectedRoute.copy(
            currentPaths = listOf(demoPaths[1]),
            businessEvidence = listOf(
                RouteBusinessStatus("service:demo-web", "https://web.example/", "demo-candidate-direct", "demo-network", "unavailable",
                    "2030-01-01T00:00:00Z", "2030-01-01T00:00:30Z"),
                RouteBusinessStatus("service:demo-api", "https://api.example/", "demo-candidate-fallback", "demo-network"),
            ),
        )
        LoomHomeScreen(homeState(HomeTab.CONNECTION, status = connectedStatus, profiles = multipleProfiles,
            join = readyEnrollment, route = route, activeRoute = route))
    }
}

@PreviewTest
@Preview(name = "configuration-not-joined", widthDp = 412, heightDp = 915, locale = "zh-rCN", fontScale = 1.0f)
@Composable
fun configurationNotJoined() {
    LoomTheme { LoomHomeScreen(homeState(HomeTab.CONFIGURATION)) }
}

@PreviewTest
@Preview(name = "configuration-empty", widthDp = 412, heightDp = 915, locale = "zh-rCN", fontScale = 1.0f)
@Composable
fun configurationEmpty() {
    LoomTheme {
        LoomHomeScreen(homeState(HomeTab.CONFIGURATION, profiles = ProfileIndex(emptyList(), "")))
    }
}

@PreviewTest
@Preview(name = "connection-empty", widthDp = 412, heightDp = 915, locale = "zh-rCN", fontScale = 1.0f)
@Composable
fun connectionEmpty() {
    LoomTheme {
        LoomHomeScreen(homeState(HomeTab.CONNECTION, profiles = ProfileIndex(emptyList(), "")))
    }
}

@PreviewTest
@Preview(name = "configuration-ready-multiple-profiles", widthDp = 412, heightDp = 915, locale = "zh-rCN", fontScale = 1.0f)
@Composable
fun configurationReadyMultipleProfiles() {
    LoomTheme {
        val route = connectedRoute.copy(services = connectedRoute.services.map { it.copy(scopedInternet = true) })
        LoomHomeScreen(
            homeState(
                tab = HomeTab.CONFIGURATION,
                status = connectedStatus,
                profiles = multipleProfiles,
                join = readyEnrollment,
                route = route,
                activeRoute = route,
            ),
        )
    }
}

@PreviewTest
@Preview(name = "configuration-join-error", widthDp = 412, heightDp = 915, locale = "zh-rCN", fontScale = 1.0f)
@Composable
fun configurationJoinError() {
    LoomTheme {
        LoomHomeScreen(
            homeState(
                tab = HomeTab.CONFIGURATION,
                join = EnrollmentStatus(
                    phase = EnrollmentPhase.ERROR,
                    detail = "私有通道暂不可达；已保留同一加入事务",
                    nodeID = "demo-node",
                    deviceName = "demo-phone",
                    canAbandonPending = true,
                ),
            ),
        )
    }
}

@PreviewTest
@Preview(name = "diagnostics-connected", widthDp = 412, heightDp = 915, locale = "zh-rCN", fontScale = 1.0f)
@Composable
fun diagnosticsConnected() {
    LoomTheme {
        val route = connectedRoute.copy(
            observationDetail = "尚无本机 TCP 建连观测",
            businessEvidence = listOf(
                RouteBusinessStatus("service:demo-domestic", "https://status.example/", "demo-web-wg", "demo-network"),
                RouteBusinessStatus("service:demo-domestic", "https://web.example/", "demo-web-wg", "demo-network",
                    "available", "2030-01-02T03:04:05Z", "2030-01-02T03:05:05Z", 123, true),
            ),
        )
        LoomHomeScreen(
            homeState(
                tab = HomeTab.DIAGNOSTICS,
                status = connectedStatus.copy(trustedReport = "签名上报成功"),
                profiles = ProfileIndex(listOf(ConnectionProfile("primary", "Loom A")), "primary"),
                join = readyEnrollment,
                route = route,
            ).copy(
                diagnostics = DiagnosticsUiState(
                    components = "libbox demo-1.11.4 · core demo-v3",
                    measurements = DiagnosticMeasurements(
                        flights = listOf("开始", "成功", "失败", "取消", "超时", "执行推迟", "在途").map { it to 0L },
                        consumers = listOf("共享", "预算推迟", "消费者取消", "缓存复用检查").map { it to 0L },
                        nativeDials = null,
                    ),
                ),
                evidenceTime = Instant.parse("2030-01-02T03:04:12Z"),
            ),
        )
    }
}

@PreviewTest
@Preview(name = "profile-picker", widthDp = 412, heightDp = 915, locale = "zh-rCN", fontScale = 1.0f)
@Composable
fun profilePicker() {
    LoomTheme {
        Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
            Column(Modifier.padding(top = 520.dp)) {
                ProfilePickerContent(
                    index = multipleProfiles,
                    activeProfileId = "primary",
                    onSelect = {},
                    onDismiss = {},
                )
            }
        }
    }
}

@PreviewTest
@Preview(name = "notification-warning", widthDp = 412, heightDp = 915, locale = "zh-rCN", fontScale = 1.0f)
@Composable
fun notificationWarning() {
    LoomTheme {
        Surface(modifier = Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
            Column(Modifier.padding(22.dp)) {
                NotificationPermissionCard(onOpenSettings = {})
            }
        }
    }
}
