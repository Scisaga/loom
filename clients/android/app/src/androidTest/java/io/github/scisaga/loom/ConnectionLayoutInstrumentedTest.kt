package io.github.scisaga.loom

import android.graphics.Bitmap
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.test.assertCountEquals
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.assertIsNotSelected
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.assertIsSelected
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.onAllNodesWithTag
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.unit.dp
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.UiDevice
import io.github.scisaga.loom.enrollment.EnrollmentPhase
import io.github.scisaga.loom.enrollment.EnrollmentStatus
import io.github.scisaga.loom.profiles.ConnectionProfile
import io.github.scisaga.loom.profiles.ProfileIndex
import io.github.scisaga.loom.route.RouteBusinessStatus
import io.github.scisaga.loom.route.RoutePathStatus
import io.github.scisaga.loom.route.RouteStatus
import io.github.scisaga.loom.route.ServicePolicyOption
import io.github.scisaga.loom.route.ServicePolicyStatus
import io.github.scisaga.loom.vpn.ConnectionPhase
import io.github.scisaga.loom.vpn.VpnStatus
import io.github.scisaga.loom.vpn.waitingForNetwork
import java.io.File
import java.time.Instant
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test

class ConnectionLayoutInstrumentedTest {
    @get:Rule
    val compose = createComposeRule()

    private val first = ConnectionProfile("a".repeat(32), "Loom A")
    private val second = ConnectionProfile("b".repeat(32), "Loom B")
    private val ready = EnrollmentStatus(EnrollmentPhase.READY, viewDigest = "demo-certified")
    private val sample = RouteBusinessStatus(
        "internet:demo-domestic", "https://web.example/", "demo-web-wg", result = "available",
        observedAt = "2030-01-02T03:04:05Z", validUntil = "2030-01-02T03:05:05Z", metricMillis = 123, current = true,
    )
    private val domestic = RoutePathStatus(
        sample.scope, sample.candidate, listOf("demo-exit"), "demo-exit", "available", "2030-01-02T03:04:06Z",
    )
    private val international = RoutePathStatus(
        "internet:demo-international", "demo-intl-wg", listOf("demo-relay", "demo-intl-exit"),
        "demo-intl-exit", "available", "2030-01-02T03:04:09Z",
    )
    private val route = RouteStatus(
        currentPaths = listOf(international, domestic),
        businessEvidence = listOf(sample, sample.copy(
            scope = international.service, target = "https://api.example/health", candidate = international.candidate,
        )),
        running = true,
    )

    @Test
    fun fixedExitPathsShowBothDirectionsAndOpenPhoneDetails() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val selected = route.copy(fixedExits = mapOf(domestic.service to domestic.finalExit, international.service to international.finalExit),
            services = listOf(
                ServicePolicyStatus("demo-domestic", "demo-domestic", "demo-policy-domestic", emptyList(), scopedInternet = true),
                ServicePolicyStatus("demo-international", "demo-international", "demo-policy", emptyList(), scopedInternet = true),
            ))
        val paths = (0..3).map { index ->
            ObservedPathTraffic("demo-international", "demo-policy", international.finalExit,
                if (index == 0) listOf(international.finalExit) else listOf("demo-relay-$index", international.finalExit),
                if (index % 2 == 0) "WG" else "Hy2", (index + 18).toULong() * 1048576uL, (680 - index).toULong() * 1024uL,
                0uL, 1)
        }
        val traffic = mutableStateOf(PathTrafficSnapshot(Instant.parse("2030-01-02T03:04:20Z"), paths))
        val state = home(first).copy(status = VpnStatus(ConnectionPhase.CONNECTED, activeProfileId = first.id),
            activeRoute = selected,
            pathTraffic = { traffic.value })
        compose.setContent {
            BoxWithConstraints(Modifier.fillMaxSize()) {
                LoomTheme { LoomHomeScreen(state.copy(wideWindow = maxWidth >= 1044.dp)) }
            }
        }
        compose.onNodeWithText("680 KiB").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("18 MiB").assertIsDisplayed()
        compose.onNodeWithText("单连接聚合", substring = true).assertDoesNotExist()
        if (UiDevice.getInstance(instrumentation).executeShellCommand("getprop ro.kernel.qemu").trim() == "1") {
            val screenshot = compose.onRoot().captureToImage().asAndroidBitmap()
            File(instrumentation.targetContext.getExternalFilesDir(null), "demo-fixed-exit-paths.png").outputStream().use {
                assertTrue(screenshot.compress(Bitmap.CompressFormat.PNG, 100, it))
            }
        }
        compose.runOnIdle {
            traffic.value = PathTrafficSnapshot(traffic.value.at.plusSeconds(5), paths.map {
                it.copy(download = it.download + 24uL * 1048576uL)
            })
        }
        compose.onNodeWithText("42 MiB").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("18 MiB").assertDoesNotExist()
        if (compose.onAllNodesWithTag("tablet-connections").fetchSemanticsNodes().isNotEmpty()) {
            compose.onNodeWithText("有效上行").assertIsDisplayed()
            compose.onNodeWithText("补发字节").assertIsDisplayed()
            return
        }
        compose.onNodeWithTag("open-path-traffic-${international.service}").performScrollTo().performClick()
        compose.onAllNodesWithText("补发字节").assertCountEquals(4)
        compose.onNodeWithTag("close-path-traffic").performClick()
        compose.onNodeWithText("680 KiB").performScrollTo().assertIsDisplayed()
    }

    @Test
    fun screenOffInboundUsesOneAccessibleDeviceSwitch() {
        val state = mutableStateOf(home(first).copy(selectedTab = HomeTab.CONFIGURATION))
        compose.setContent {
            LoomTheme {
                LoomHomeScreen(state.value, HomeUiActions(
                    onScreenOffInbound = { state.value = state.value.copy(keepScreenOffInbound = it) },
                ))
            }
        }
        val toggle = compose.onNodeWithTag("screen-off-inbound")
        toggle.performScrollTo().assertIsDisplayed().assertIsOn().performClick()
        toggle.assertIsOff().performClick()
        toggle.assertIsOn()
    }

    @Test
    fun phoneOneProfileStartsDirectlyAndShowsSelectorWhenThereAreTwo() {
        val state = mutableStateOf(home(first))
        val actions = mutableListOf<String>()
        compose.setContent {
            LoomTheme {
                LoomHomeScreen(state.value, HomeUiActions(
                    onChooseProfile = { actions += "choose" },
                    onConnect = { actions += "connect:$it" },
                    onDisconnect = { actions += "disconnect:$it" },
                    onRefreshEnrollment = { actions += "refresh:$it" },
                ))
            }
        }
        val toggle = compose.onNodeWithTag("connection-toggle")
        val selector = compose.onNodeWithTag("choose-profile")
        selector.assertDoesNotExist()
        toggle.assertTextEquals("连接 Loom A").performClick()
        compose.runOnIdle {
            assertEquals(listOf("connect:${first.id}"), actions)
            state.value = state.value.copy(status = VpnStatus(ConnectionPhase.STARTING, requestedProfileId = first.id))
        }
        selector.assertDoesNotExist()
        toggle.assertTextEquals("取消连接").performClick()
        compose.runOnIdle {
            assertEquals("disconnect:${first.id}", actions.last())
            state.value = state.value.copy(status = VpnStatus(ConnectionPhase.CONNECTED, activeProfileId = first.id))
        }
        toggle.assertTextEquals("断开")
        selector.assertDoesNotExist()
        compose.runOnIdle { state.value = state.value.copy(profiles = ProfileIndex(listOf(first, second), second.id)) }
        toggle.assertTextEquals("切换到 Loom B")
        selector.performClick()
        compose.runOnIdle {
            assertEquals("choose", actions.last())
            state.value = state.value.copy(
                selectedTab = HomeTab.CONFIGURATION,
                join = ready.copy(phase = EnrollmentPhase.ERROR, detail = "已加入，配置更新失败"),
            )
        }
        val service = compose.onNodeWithTag("service-policy-card").getUnclippedBoundsInRoot()
        val enrollment = compose.onNodeWithTag("enrollment-card").getUnclippedBoundsInRoot()
        assertTrue(service.bottom < enrollment.top)
        compose.onNodeWithText("重新检查").performScrollTo().performClick()
        compose.runOnIdle { assertEquals("refresh:${second.id}", actions.last()) }
    }

    @Test
    fun currentPathDetailsShowEveryServiceInOrderDuringReadbacks() {
        val state = mutableStateOf(home(first).copy(
            status = VpnStatus(ConnectionPhase.CONNECTED, activeProfileId = first.id),
            activeRoute = route,
        ))
        compose.setContent { LoomTheme { LoomHomeScreen(state.value) } }
        val firstDetail = compose.onNodeWithTag("route-detail-${domestic.service}")
        val secondDetail = compose.onNodeWithTag("route-detail-${international.service}")
        assertTrue(firstDetail.getUnclippedBoundsInRoot().bottom < secondDetail.getUnclippedBoundsInRoot().top)
        compose.onNodeWithText("实际候选：${international.candidate}").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("实际候选：${domestic.candidate}").assertExists()

        fun readback(paths: List<RoutePathStatus>, missing: List<String> = emptyList()) = compose.runOnIdle {
            state.value = state.value.copy(activeRoute = route.copy(currentPaths = paths, scopesWithoutPath = missing))
        }
        val updated = international.copy(candidate = "demo-intl-wg-via-relay")
        readback(listOf(domestic, updated))
        assertTrue(firstDetail.getUnclippedBoundsInRoot().bottom < secondDetail.getUnclippedBoundsInRoot().top)
        compose.onNodeWithText("实际候选：${updated.candidate}").performScrollTo().assertIsDisplayed()
        readback(listOf(domestic), missing = listOf(international.service))
        compose.onNodeWithText("该服务当前没有已选路径").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("实际候选：${domestic.candidate}").assertExists()
        compose.onNodeWithText("实际候选：${updated.candidate}").assertDoesNotExist()
        readback(listOf(updated, domestic))
        compose.onNodeWithText("实际候选：${updated.candidate}").performScrollTo().assertIsDisplayed()
        compose.onNodeWithTag("route-details-close").performScrollTo().performClick()
        secondDetail.assertDoesNotExist()
        compose.onNodeWithTag("route-details-open").assertTextEquals("查看 2 项详情").performScrollTo().performClick()
        firstDetail.assertExists()
        secondDetail.assertExists()
        compose.onNodeWithText("上一项").assertDoesNotExist()
        compose.onNodeWithText("下一项").assertDoesNotExist()
    }

    @Test
    fun tabletPendingSwitchStaysOffAndCancellableWithoutContinuousAnimation() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        assumeTrue(instrumentation.targetContext.resources.configuration.screenWidthDp >= 1044)
        val waiting = home(first).copy(
            status = VpnStatus(ConnectionPhase.STARTING, requestedProfileId = first.id),
            wideWindow = true, connectableProfiles = setOf(first.id),
        )
        val cancelled = mutableListOf<String>()
        val state = mutableStateOf(waiting)
        // Freeze before composition. Auto-advance otherwise cancels infinite
        // animations on entry and two captures of a spinner can look identical.
        compose.mainClock.autoAdvance = false
        val toggle = compose.onNodeWithTag("tablet-switch-${first.id}")
        try {
            compose.setContent {
                LoomTheme { LoomHomeScreen(state.value, HomeUiActions(onDisconnect = { cancelled += it })) }
            }
            compose.mainClock.advanceTimeBy(1_000)
            compose.onNodeWithText("正在连接").assertIsDisplayed()
            toggle.assertIsOff().assertIsEnabled()
            val before = toggle.captureToImage().asAndroidBitmap()
            compose.mainClock.advanceTimeBy(320)
            assertTrue("pending switch kept animating", before.sameAs(toggle.captureToImage().asAndroidBitmap()))
            compose.runOnIdle { state.value = waiting.copy(status = waiting.status.waitingForNetwork(first.id)) }
            compose.mainClock.advanceTimeBy(64)
            compose.onNodeWithText("等待网络恢复").assertIsDisplayed()
            toggle.assertIsOff().assertIsEnabled()
        } finally {
            compose.mainClock.autoAdvance = true
        }
        toggle.assertIsOff().performClick()
        compose.runOnIdle { assertEquals(listOf(first.id), cancelled) }
    }

    @Test
    fun tabletDrawsConfirmedSwitchBeforePathsAndKeepsReopenedPageComplete() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        assumeTrue(instrumentation.targetContext.resources.configuration.screenWidthDp >= 1044)
        val waiting = home(first).copy(
            status = VpnStatus(ConnectionPhase.STARTING, requestedProfileId = first.id),
            activeRoute = route, wideWindow = true, connectableProfiles = setOf(first.id),
        )
        val connected = waiting.copy(
            status = VpnStatus(ConnectionPhase.CONNECTED, requestedProfileId = first.id, activeProfileId = first.id),
        )
        val state = mutableStateOf(waiting)
        val toggle = compose.onNodeWithTag("tablet-switch-${first.id}")
        val details = compose.onNodeWithTag("route-details-inline")
        compose.setContent { LoomTheme { LoomHomeScreen(state.value) } }
        // A route readback can arrive while the VPN is still starting.
        toggle.assertIsOff()
        details.assertDoesNotExist()
        compose.mainClock.autoAdvance = false
        try {
            fun draw(next: HomeUiState) {
                compose.runOnIdle { state.value = next }
                compose.mainClock.advanceTimeByFrame()
            }
            draw(connected)
            toggle.assertIsOn()
            compose.onNodeWithTag("path-profile-name").assertTextEquals(first.name)
            details.assertDoesNotExist()
            // Finish a frame with the confirmed header before submitting the
            // rows for recomposition. No timer or traffic observation is needed.
            compose.mainClock.advanceTimeByFrame()
            toggle.assertIsOn()
            compose.mainClock.advanceTimeByFrame()
            details.assertExists()
            draw(connected.copy(selectedTab = HomeTab.CONFIGURATION))
            details.assertDoesNotExist()
            draw(connected)
            details.assertExists()
            draw(waiting)
            draw(connected)
            details.assertDoesNotExist()
            draw(waiting)
            compose.mainClock.advanceTimeByFrame()
            toggle.assertIsOff()
            details.assertDoesNotExist()
        } finally {
            compose.mainClock.autoAdvance = true
        }
    }

    @Test
    fun tabletPathsExtendThePageAndSwitchesTrackTheRunningProfile() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        assumeTrue(instrumentation.targetContext.resources.configuration.screenWidthDp >= 1044)
        val active = VpnStatus(ConnectionPhase.CONNECTED, requestedProfileId = first.id, activeProfileId = first.id)
        val longRoute = route.copy(businessEvidence = route.businessEvidence + (1..12).map {
            sample.copy(target = "https://probe-$it.example/")
        })
        val state = mutableStateOf(home(first, second).copy(
            status = active, activeRoute = longRoute, wideWindow = true, connectableProfiles = setOf(first.id, second.id),
        ))
        val actions = mutableListOf<String>()
        compose.setContent {
            LoomTheme {
                LoomHomeScreen(state.value, HomeUiActions(
                    onConnect = { actions += "connect:$it" },
                    onDisconnect = { actions += "disconnect:$it" },
                ))
            }
        }
        val firstSwitch = compose.onNodeWithTag("tablet-switch-${first.id}")
        val secondSwitch = compose.onNodeWithTag("tablet-switch-${second.id}")
        val left = compose.onNodeWithTag("tablet-profile-list")
        val leftBounds = left.getUnclippedBoundsInRoot()
        val right = compose.onNodeWithTag("route-summary-card").getUnclippedBoundsInRoot()
        val workspace = compose.onNodeWithTag("tablet-connections").getUnclippedBoundsInRoot()
        val page = compose.onNodeWithTag("tablet-connection-page").getUnclippedBoundsInRoot()
        assertEquals(workspace.top, leftBounds.top)
        assertEquals(workspace.top, right.top)
        assertEquals(workspace.right, right.right)
        assertEquals(workspace.bottom, right.bottom)
        assertTrue(right.bottom > page.bottom)
        compose.onAllNodesWithTag("route-chain-horizontal").assertCountEquals(2)
        val lastPath = compose.onNodeWithTag("route-detail-${international.service}").getUnclippedBoundsInRoot()
        val observation = compose.onNodeWithTag("business-evidence").getUnclippedBoundsInRoot()
        assertTrue(lastPath.bottom < observation.top)
        compose.onNodeWithTag("path-profile-name").assertTextEquals(first.name)
        compose.onNodeWithTag("choose-profile").assertDoesNotExist()
        firstSwitch.assertIsOn()
        secondSwitch.assertIsOff().assertIsEnabled()
        val device = UiDevice.getInstance(instrumentation)
        if (device.executeShellCommand("getprop ro.kernel.qemu").trim() == "1") {
            val screenshot = compose.onRoot().captureToImage().asAndroidBitmap()
            File(instrumentation.targetContext.getExternalFilesDir(null), "demo-tablet-connected.png").outputStream().use {
                assertTrue(screenshot.compress(Bitmap.CompressFormat.PNG, 100, it))
            }
        }
        val close = compose.onNodeWithTag("route-details-close")
        close.performScrollTo().assertIsDisplayed()
        val scrolled = leftBounds.top - left.getUnclippedBoundsInRoot().top
        assertTrue(scrolled > 0.dp)
        val lastObservation = compose.onNodeWithTag("business-target-${sample.scope}-https://probe-12.example/").getUnclippedBoundsInRoot()
        assertTrue(lastObservation.bottom <= close.getUnclippedBoundsInRoot().top)
        val density = instrumentation.targetContext.resources.displayMetrics.density
        compose.onNodeWithTag("tablet-connection-page").performSemanticsAction(SemanticsActions.ScrollBy) { scrollBy ->
            scrollBy(0f, -scrolled.value * density)
        }
        secondSwitch.assertIsDisplayed().performClick()
        compose.runOnIdle {
            assertEquals("connect:${second.id}", actions.last())
            state.value = state.value.copy(status = active.copy(requestedProfileId = second.id))
        }
        firstSwitch.assertIsOn().assertIsNotEnabled()
        secondSwitch.assertIsOff().performClick()
        compose.onNodeWithTag("path-profile-name").assertTextEquals(first.name)
        compose.runOnIdle {
            assertEquals("disconnect:${second.id}", actions.last())
            state.value = state.value.copy(status = active.copy(requestedProfileId = second.id, activeProfileId = second.id))
        }
        firstSwitch.assertIsOff()
        secondSwitch.assertIsOn().performClick()
        compose.runOnIdle { assertEquals("disconnect:${second.id}", actions.last()) }
        compose.onNodeWithTag("path-profile-name").assertTextEquals(second.name)
    }

    @Test
    fun serviceActionsShareTheNameRowAboveThePolicyGroup() {
        val service = ServicePolicyStatus(
            "demo-domestic", "国内站点", "demo-policy-a",
            listOf(ServicePolicyOption("demo-policy-a", "固定出口 A"), ServicePolicyOption("demo-policy-d", "固定出口 D")),
            scopedInternet = true,
        )
        val actions = mutableListOf<List<String>>()
        val state = mutableStateOf(home(first).copy(
            selectedTab = HomeTab.CONFIGURATION, route = RouteStatus(available = true, running = true, services = listOf(service)),
        ))
        compose.setContent {
            LoomTheme {
                LoomHomeScreen(state.value, HomeUiActions(
                    onRebuildService = { profile, serviceID -> actions += listOf(profile, serviceID) },
                    onSelectRoute = { profile, serviceID, policy -> actions += listOf(profile, serviceID, policy) },
                ))
            }
        }

        val group = compose.onNodeWithTag("service-policy-group-${service.serviceID}")
        val firstPolicy = compose.onNodeWithTag("service-policy-${service.serviceID}-demo-policy-a")
        val secondPolicy = compose.onNodeWithTag("service-policy-${service.serviceID}-demo-policy-d")
        firstPolicy.performScrollTo().assertIsSelected()
        secondPolicy.assertIsNotSelected()
        val firstBounds = firstPolicy.getUnclippedBoundsInRoot()
        val secondBounds = secondPolicy.getUnclippedBoundsInRoot()
        assertEquals(firstBounds.left, secondBounds.left)
        assertEquals(firstBounds.right, secondBounds.right)
        assertTrue(secondBounds.top - firstBounds.bottom in 0.dp..2.dp)
        secondPolicy.performScrollTo().performClick()
        compose.runOnIdle {
            assertEquals(listOf(first.id, service.serviceID, "demo-policy-d"), actions.last())
            state.value = state.value.copy(route = state.value.route.copy(services = listOf(service.copy(policyID = "demo-policy-d"))))
        }
        secondPolicy.assertIsSelected()

        val stop = compose.onNodeWithTag("service-enabled-${service.serviceID}")
        val rebuild = compose.onNodeWithTag("service-rebuild-${service.serviceID}")
        stop.performScrollTo().assertIsDisplayed().assertTextEquals("停用")
        rebuild.assertIsDisplayed().assertTextEquals("重建")
        val nameBounds = compose.onNodeWithText(service.name).getUnclippedBoundsInRoot()
        val stopBounds = stop.getUnclippedBoundsInRoot()
        val rebuildBounds = rebuild.getUnclippedBoundsInRoot()
        val groupBounds = group.getUnclippedBoundsInRoot()
        assertEquals(groupBounds.left, nameBounds.left)
        assertTrue(nameBounds.right < stopBounds.left)
        assertTrue(nameBounds.top >= stopBounds.top && nameBounds.bottom <= stopBounds.bottom)
        assertEquals(stopBounds.top, rebuildBounds.top)
        assertTrue(stopBounds.right < rebuildBounds.left)
        assertEquals(groupBounds.right, rebuildBounds.right)
        assertTrue(rebuildBounds.bottom <= groupBounds.top)
        compose.onNodeWithText("新连接使用当前优选路径", substring = true).assertDoesNotExist()
        compose.onNodeWithText("重建会关闭", substring = true).assertDoesNotExist()
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        if (UiDevice.getInstance(instrumentation).executeShellCommand("getprop ro.kernel.qemu").trim() == "1") {
            val screenshot = compose.onRoot().captureToImage().asAndroidBitmap()
            File(instrumentation.targetContext.getExternalFilesDir(null), "demo-service-policies.png").outputStream().use {
                assertTrue(screenshot.compress(Bitmap.CompressFormat.PNG, 100, it))
            }
        }
        rebuild.performClick()
        compose.runOnIdle { assertEquals(listOf(first.id, service.serviceID), actions.last()) }
        stop.performClick()
        compose.runOnIdle {
            assertEquals(listOf(first.id, service.serviceID, ""), actions.last())
            val route = state.value.route
            state.value = state.value.copy(route = route.copy(services = listOf(route.services.single().copy(enabled = false))))
        }
        rebuild.assertDoesNotExist()
        secondPolicy.assertIsNotSelected()
        stop.assertTextEquals("启用").performClick()
        compose.runOnIdle { assertEquals(listOf(first.id, service.serviceID, "demo-policy-d"), actions.last()) }
    }

    private fun home(vararg profiles: ConnectionProfile) = HomeUiState(
        VpnStatus(), ProfileIndex(profiles.toList(), profiles.first().id), ready, RouteStatus(), RouteStatus(),
        notificationsAllowed = true, selectedTab = HomeTab.CONNECTION,
        evidenceTime = Instant.parse("2030-01-02T03:04:12Z"),
    )
}
