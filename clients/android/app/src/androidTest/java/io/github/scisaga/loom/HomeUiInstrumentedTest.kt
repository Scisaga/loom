package io.github.scisaga.loom

import android.Manifest
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.junit4.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.rule.GrantPermissionRule
import androidx.test.uiautomator.By
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import kotlin.math.abs
import org.junit.Assert.assertTrue
import org.junit.Assert.assertEquals
import org.junit.Assume.assumeTrue
import io.github.scisaga.loom.profiles.ProfileCatalog
import io.github.scisaga.loom.enrollment.ManagedProfileStore
import java.io.File
import org.junit.Rule
import org.junit.Test

class HomeUiInstrumentedTest {
    @get:Rule(order = 0)
    val cameraPermission: GrantPermissionRule = GrantPermissionRule.grant(Manifest.permission.CAMERA)

    @get:Rule(order = 1)
    val compose = createAndroidComposeRule<MainActivity>()

    @Test
    fun deleteFinalDisconnectedProfileReturnsToScanFirstEntry() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val device = UiDevice.getInstance(instrumentation)
        assumeTrue("deletion fixture is emulator-only", device.executeShellCommand("getprop ro.kernel.qemu").trim() == "1")
        val catalog = ProfileCatalog.get(compose.activity)
        assumeTrue(catalog.state.value.profiles.isEmpty())
        val removed = catalog.createForEnrollment { id ->
            assertEquals(null, ManagedProfileStore(compose.activity, id).state())
        }.id
        device.wait(Until.findObject(By.res("com.android.permissioncontroller:id/permission_allow_button")), 3_000)?.click()
        compose.onNodeWithTag("connection-toggle").assertIsDisplayed().assertIsNotEnabled()
        compose.onNodeWithTag("choose-profile").assertDoesNotExist()
        compose.onNodeWithTag("tab-configuration").performClick()
        compose.onNodeWithTag("profile-menu-$removed").performClick()
        compose.onNodeWithTag("profile-delete-$removed").assertIsEnabled()
        device.takeScreenshot(File(compose.activity.getExternalFilesDir(null), "demo-profile-actions.png"))
        compose.onNodeWithTag("profile-delete-$removed").performClick()
        compose.onNodeWithText("删除").performClick()
        compose.waitUntil(10_000) { catalog.state.value.profiles.isEmpty() }
        compose.onNodeWithTag("profiles-empty").performScrollTo().assertIsDisplayed()
        compose.onNodeWithTag("service-policy-card").assertDoesNotExist()
        compose.activityRule.scenario.recreate()
        compose.onNodeWithTag("profiles-empty").performScrollTo().assertIsDisplayed()
        compose.onNodeWithTag("loom-wordmark").assertIsDisplayed()
        device.takeScreenshot(File(compose.activity.getExternalFilesDir(null), "demo-profiles-empty.png"))
        compose.onNodeWithTag("add-profile").assertIsDisplayed()
        compose.onNodeWithTag("import-new-profile").assertIsDisplayed()
    }

    @Test
    fun freshUiStartsWithScanBeforeAnyProfileIsCreated() {
        val catalog = ProfileCatalog.get(compose.activity)
        assumeTrue(catalog.state.value.profiles.isEmpty())
        val device = UiDevice.getInstance(InstrumentationRegistry.getInstrumentation())
        device.wait(Until.findObject(By.res("com.android.permissioncontroller:id/permission_allow_button")), 3_000)?.click()
        assertTrue("normal application UI did not open", device.wait(Until.hasObject(By.desc("Loom")), 10_000))
        compose.onNodeWithContentDescription("Loom").assertIsDisplayed()
        compose.onNodeWithText("LOOM").assertIsDisplayed()
        val logoTop = compose.onNodeWithTag("loom-mark").fetchSemanticsNode().boundsInRoot.top
        val wordmarkTop = compose.onNodeWithTag("loom-wordmark").fetchSemanticsNode().boundsInRoot.top
        val density = compose.activity.resources.displayMetrics.density
        assertTrue("LOOM 字标未做光学顶边对齐", abs((logoTop - wordmarkTop) - 4 * density) <= density)
        compose.onNodeWithTag("home-tabs").assertIsDisplayed()
        compose.onNodeWithTag("connection-toggle").assertDoesNotExist()
        compose.onNodeWithTag("choose-profile").assertDoesNotExist()
        compose.onNodeWithTag("import-new-profile").assertIsDisplayed()
        compose.onNodeWithTag("add-profile").performClick()
        compose.onNodeWithTag("invite-scanner").assertIsDisplayed()
        assertTrue(catalog.state.value.profiles.isEmpty())
        compose.onNodeWithTag("close-invite-scanner").performClick()
        compose.onNodeWithTag("invite-scanner").assertDoesNotExist()
        assertTrue(catalog.state.value.profiles.isEmpty())

        compose.onNodeWithTag("tab-configuration").performClick()
        compose.onNodeWithTag("profiles-empty").assertIsDisplayed()
        compose.onNodeWithTag("add-profile").assertIsDisplayed()
        compose.onNodeWithTag("service-policy-card").assertDoesNotExist()

        compose.onNodeWithTag("tab-diagnostics").performClick()
        compose.onNodeWithTag("network-evidence-card").assertIsDisplayed()
        compose.waitUntil(10_000) { compose.onAllNodesWithText("开始").fetchSemanticsNodes().isNotEmpty() }
        compose.onNodeWithText("开始").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("未上报").performScrollTo().assertIsDisplayed()
    }
}
