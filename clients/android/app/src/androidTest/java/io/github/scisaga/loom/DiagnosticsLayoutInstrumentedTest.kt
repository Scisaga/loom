package io.github.scisaga.loom

import android.graphics.Bitmap
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.graphics.asAndroidBitmap
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.captureToImage
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.onRoot
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.platform.app.InstrumentationRegistry
import io.github.scisaga.loom.enrollment.EnrollmentStatus
import io.github.scisaga.loom.profiles.ConnectionProfile
import io.github.scisaga.loom.profiles.ProfileIndex
import io.github.scisaga.loom.route.RouteBusinessStatus
import io.github.scisaga.loom.route.RouteStatus
import io.github.scisaga.loom.vpn.ConnectionPhase
import io.github.scisaga.loom.vpn.VpnStatus
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import java.io.File
import java.time.Instant

class DiagnosticsLayoutInstrumentedTest {
    @get:Rule
    val compose = createComposeRule()

    @Test
    fun diagnosticsShowsActiveEvidenceAndRetainsOriginalTimesAfterExpiry() {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val arguments = InstrumentationRegistry.getArguments()
        val wide = context.resources.configuration.screenWidthDp >= 1240
        arguments.getString("demoDiagnosticsWide")?.let { assertEquals(it.toBooleanStrict(), wide) }
        val active = ConnectionProfile("a".repeat(32), "Loom A")
        val viewed = ConnectionProfile("b".repeat(32), "Loom B")
        val observed = RouteBusinessStatus(
            scope = "service:demo-domestic",
            target = "https://web.example/",
            candidate = "demo-web-wg",
            result = "available",
            observedAt = "2030-01-02T03:04:05Z",
            validUntil = "2030-01-02T03:05:05Z",
            metricMillis = 123,
            current = true,
        )
        val missing = RouteBusinessStatus(observed.scope, "https://status.example/", observed.candidate)
        val measurements = projectDiagnosticMeasurements(JSONObject("""
            {"host":{"flights":{"started":0,"succeeded":0,"failed":0,"canceled":0,"deadline":0,"deferred":0,"in_flight":0},
            "shared":0,"admission_deferred":0,"consumer_canceled":0,"cache_reused":0},"native":null}
        """.trimIndent()))
        val state = mutableStateOf(HomeUiState(
            status = VpnStatus(
                phase = ConnectionPhase.CONNECTED,
                activeProfileId = active.id,
                deviceName = "demo-phone",
                trustedReport = "签名上报成功",
            ),
            profiles = ProfileIndex(listOf(active, viewed), viewed.id),
            join = EnrollmentStatus(),
            route = RouteStatus(businessEvidence = listOf(RouteBusinessStatus("service:demo-viewed", "https://viewed.example/"))),
            activeRoute = RouteStatus(businessEvidence = listOf(missing, observed), running = true),
            notificationsAllowed = true,
            selectedTab = HomeTab.CONNECTION,
            evidenceTime = Instant.parse("2030-01-02T03:04:12Z"),
            diagnostics = DiagnosticsUiState("libbox demo-1.11.4 · core demo-v3", measurements),
            wideWindow = wide,
        ))
        compose.setContent {
            LoomTheme {
                LoomHomeScreen(state.value, HomeUiActions(onTabSelected = { state.value = state.value.copy(selectedTab = it) }))
            }
        }
        compose.onNodeWithTag("tab-diagnostics").performClick()
        compose.onNodeWithText("配置  Loom A").assertIsDisplayed()
        compose.onNodeWithText("签名上报成功").assertIsDisplayed()
        compose.onNodeWithText("https://viewed.example/").assertDoesNotExist()

        val observations = compose.onNodeWithTag("diagnostics-observations").getUnclippedBoundsInRoot()
        val trust = compose.onNodeWithTag("diagnostics-trust-boundary").getUnclippedBoundsInRoot()
        if (wide) {
            assertTrue(observations.right < trust.left)
            assertEquals(observations.top, trust.top)
            compose.onNodeWithText("采样与有效期").assertIsDisplayed()
        } else {
            assertTrue(observations.bottom < trust.top)
            assertEquals(observations.left, trust.left)
        }
        val sample = hasAnyAncestor(hasTestTag("business-target-${observed.scope}-${observed.target}"))
        val noSample = hasAnyAncestor(hasTestTag("business-target-${missing.scope}-${missing.target}"))
        compose.onNode(sample and hasText("当前可用")).assertIsDisplayed()
        compose.onNode(noSample and hasText("尚无对应观测")).assertIsDisplayed()
        compose.onNode(noSample and hasText("采样", substring = true)).assertDoesNotExist()
        compose.onNodeWithTag("native-tcp-observation").assertIsDisplayed()
        if (arguments.getString("demoCaptureDiagnostics") == "true") {
            val size = if (wide) "tablet" else "phone"
            val image = compose.onRoot().captureToImage().asAndroidBitmap()
            File(context.getExternalFilesDir(null), "demo-diagnostics-$size.png").outputStream().use {
                assertTrue(image.compress(Bitmap.CompressFormat.PNG, 100, it))
            }
        }

        compose.runOnIdle { state.value = state.value.copy(evidenceTime = Instant.parse(observed.validUntil)) }
        compose.onNode(sample and hasText("当前可用")).assertDoesNotExist()
        compose.onNode(sample and hasText("历史可用 · 当前未知")).assertIsDisplayed()
        val originalTimes = hasText("2030-01-02 UTC", substring = true) and
            hasText("采样 03:04:05", substring = true) and hasText("有效至 03:05:05", substring = true)
        compose.onNode(sample and originalTimes).assertIsDisplayed()
        compose.onNodeWithText("原生拨号").performScrollTo().assertIsDisplayed()
        compose.onNodeWithTag("home-tabs").assertIsDisplayed()
    }
}
