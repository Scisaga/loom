package io.github.scisaga.loom

import android.content.Intent
import androidx.core.content.ContextCompat
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.assertIsOff
import androidx.compose.ui.test.assertIsOn
import androidx.compose.ui.test.assertTextEquals
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasTestTag
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.test.core.app.ActivityScenario
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.test.platform.app.InstrumentationRegistry
import androidx.test.uiautomator.By
import androidx.test.uiautomator.BySelector
import androidx.test.uiautomator.StaleObjectException
import androidx.test.uiautomator.UiDevice
import androidx.test.uiautomator.Until
import io.github.scisaga.loom.enrollment.EnrollmentManager
import io.github.scisaga.loom.enrollment.EnrollmentPhase
import io.github.scisaga.loom.enrollment.ManagedProfileStore
import io.github.scisaga.loom.enrollment.HealthReporter
import io.github.scisaga.loom.profiles.ProfileCatalog
import io.github.scisaga.loom.route.RouteManager
import io.github.scisaga.loom.vpn.ConnectionPhase
import io.github.scisaga.loom.vpn.LoomVpnService
import io.github.scisaga.loom.vpn.VpnConnectionPreference
import io.github.scisaga.loom.vpn.VpnRuntime
import java.io.File
import java.io.ByteArrayOutputStream
import java.net.InetSocketAddress
import java.net.InetAddress
import java.net.Socket
import java.net.URL
import java.math.BigInteger
import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.CertificateFactory
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLContext
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLSocket
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.TrustManagerFactory
import org.json.JSONObject
import org.json.JSONArray
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicReference

/** Opt-in real daemon fixture; no fabricated View, identity, runtime or health. */
class CertifiedRuntimeInstrumentedTest {
    private var originalTLS: SSLContext? = null
    private var activity: ActivityScenario<MainActivity>? = null

    @After
    fun restoreFixtureTrust() {
        activity?.close()
        originalTLS?.let(SSLContext::setDefault)
    }

    @get:Rule
    val compose = createEmptyComposeRule()

    @Test
    fun formalJoinVpnAndWithdrawal() {
        val instrumentation = InstrumentationRegistry.getInstrumentation()
        val args = InstrumentationRegistry.getArguments()
        assumeTrue("requires an owned live control fixture", args.getString("demoFixture") == "true")
        val deployed = args.getString("demoDeployed") == "true"
        val automaticReports = args.getString("demoAutomaticReports") == "true"
        val reportDiagnostics = args.getString("demoReportDiagnostics") == "true"
        val device = UiDevice.getInstance(instrumentation)
        assertEquals("1", device.executeShellCommand("getprop ro.kernel.qemu").trim())
        fun clickSystem(selector: BySelector, label: String) {
            val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(30)
            while (System.nanoTime() < end) {
                device.waitForIdle(1_000)
                val node = device.wait(Until.findObject(selector), 1_000) ?: continue
                try {
                    node.click()
                    return
                } catch (_: StaleObjectException) {
                    // DocumentsUI replaces its loading rows; resolve the real row again.
                }
            }
            error(label)
        }
        fun importInvitation(filename: String) {
            compose.onNodeWithTag("tab-configuration").performClick()
            compose.onNodeWithTag("import-new-profile").performScrollTo().performClick()
            val invitation = By.res("android:id/title").text(filename)
            if (!device.wait(Until.hasObject(invitation), 3_000)) {
                clickSystem(By.desc("Show roots"), "normal document picker did not open")
                assertTrue("document picker drawer did not open", device.wait(Until.hasObject(By.text("Open from")), 10_000))
                clickSystem(By.res("android:id/title").text("Downloads"), "Downloads root is absent")
                assertTrue("Downloads navigation did not finish", device.wait(Until.gone(By.text("Open from")), 10_000))
            }
            clickSystem(invitation, "normal document picker did not expose the demo invitation")
        }
        val context = instrumentation.targetContext
        val directory = checkNotNull(context.getExternalFilesDir(null))
        val fixture = JSONObject(File(directory, "demo-runtime.json").readText())
        val resume = args.getString("demoResume") == "true"
        val independentServices = args.getString("demoServices") == "true"
        val serviceCount = if (independentServices) 2 else 1
        val ca = CertificateFactory.getInstance("X.509").generateCertificate(File(directory, "demo-ca.pem").inputStream())
        val trust = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null); setCertificateEntry("demo", ca) }
        val managers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(trust) }
        val tls = SSLContext.getInstance("TLS").apply { init(null, managers.trustManagers, null) }
        // Set fixture trust before activity launch can restore a prior VPN and
        // initialize the process's default TLS factory. Production trust stays intact.
        if (independentServices) {
            originalTLS = SSLContext.getDefault()
            SSLContext.setDefault(tls)
        }
        activity = ActivityScenario.launch(MainActivity::class.java)
        if (args.getString("demoInternetRanges") == "true") {
            device.wait(Until.findObject(By.res("com.android.permissioncontroller:id/permission_allow_button")), 3_000)?.click()
        }
        val demoName = args.getString("demoNewProfile")
        val shouldJoin = !resume && args.getString("demoJoined") != "true"
        if (demoName != null) {
            check(shouldJoin)
            // End a previous fixture through the service's ordinary stop
            // command; retain every profile and its protected identity.
            ContextCompat.startForegroundService(
                context, Intent(context, LoomVpnService::class.java).setAction(LoomVpnService.ACTION_DISCONNECT),
            )
            compose.waitUntil(45_000) {
                !VpnConnectionPreference(context).desiredConnected() &&
                    VpnRuntime.status.value.phase == ConnectionPhase.DISCONNECTED
            }
        }
        val catalog = ProfileCatalog.get(context)
        if (shouldJoin) {
            val previous = catalog.state.value
            importInvitation("demo-android.loom-invite")
            compose.waitUntil(15_000) { catalog.state.value.profiles.size == previous.profiles.size + 1 }
            val created = checkNotNull(catalog.state.value.viewed)
            assertTrue(created.id != previous.viewedProfileId)
            if (demoName != null) catalog.rename(created.id, demoName)
        }
        val profileID = catalog.state.value.viewedProfileId
        val enrollment = EnrollmentManager.get(context)
        val routing = RouteManager.get(context)
        var nextReportDiagnostic = 0L
        var reportDiagnosticIndex = 0
        fun observeReport() {
            if (!reportDiagnostics || System.nanoTime() < nextReportDiagnostic) return
            val value = kotlinx.coroutines.runBlocking { readRuntimeReportDiagnostic(context, profileID) }
            File(directory, "demo-report-diagnostic-${reportDiagnosticIndex++}.json").writeText(value.toString())
            nextReportDiagnostic = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        }
        fun click(tag: String) {
            android.util.Log.i("LoomCertifiedFixture", "UI action: $tag")
            compose.onNodeWithTag(tag).performScrollTo().performClick()
            android.util.Log.i("LoomCertifiedFixture", "UI action completed: $tag")
        }
        fun await(label: String, seconds: Long = 60, condition: () -> Boolean) {
            val end = System.nanoTime() + TimeUnit.SECONDS.toNanos(seconds)
            var ready = condition()
            while (!ready && System.nanoTime() < end) {
                Thread.sleep(100)
                ready = condition()
            }
            assertTrue(label + "; enrollment=" + enrollment.status(profileID).value + "; runtime=" + VpnRuntime.status.value, ready)
        }
        fun mark(name: String, connected: Boolean = true) {
            compose.waitForIdle()
            if (connected) {
                compose.onNodeWithTag("connection-toggle").assertTextEquals("断开")
                if (routing.status(profileID).value.currentPaths.isEmpty()) {
                    compose.onNodeWithText("当前没有已选业务路径").assertIsDisplayed()
                }
            }
            // Only this opt-in demo fixture exports public continuity checks.
            // Never write the private key, Invite or complete protected state.
            val state = JSONObject(checkNotNull(ManagedProfileStore(context, profileID).state()).decodeToString())
            assertTrue("accepted identity must retain its authentication latch", state.getBoolean("authenticated_latch"))
            val publicHash = MessageDigest.getInstance("SHA-256").digest(state.getString("public_key").toByteArray())
                .joinToString("") { "%02x".format(it.toInt() and 0xff) }
            val value = JSONObject().put("view_digest", enrollment.status(profileID).value.viewDigest)
                .put("phase", VpnRuntime.status.value.phase.name).put("profile_id", profileID)
                .put("public_key_sha256", publicHash).put("platform", state.getString("platform"))
                .put("authenticated_latch", true).put("high_water", state.getJSONArray("high_water"))
                .put("report_sequence", state.getString("report_sequence"))
            if (deployed) {
                val paths = JSONArray()
                routing.status(profileID).value.currentPaths.forEach { path ->
                    paths.put(JSONObject().put("scope", path.service).put("candidate", path.candidate)
                        .put("final_exit", path.finalExit).put("chain", JSONArray(path.serverChain)).put("state", path.state))
                }
                value.put("actual_paths", paths)
            }
            if (resume) {
                val previous = JSONObject(File(directory, if (deployed) "demo-deployed-before-restart.json" else "demo-revoked.json").readText())
                for (field in listOf("profile_id", "public_key_sha256", "platform", "authenticated_latch")) {
                    assertEquals("upgrade must preserve the accepted demo identity: $field", previous.get(field), value.get(field))
                }
                assertTrue("report sequence must not fall after upgrade", BigInteger(value.getString("report_sequence")) >= BigInteger(previous.getString("report_sequence")))
                val current = value.getJSONArray("high_water")
                val byKey = (0 until current.length()).associate { index ->
                    val prefix = current.getJSONObject(index)
                    prefix.getString("key_id") to prefix
                }
                val earlier = previous.getJSONArray("high_water")
                for (index in 0 until earlier.length()) {
                    val prefix = earlier.getJSONObject(index)
                    val next = checkNotNull(byKey[prefix.getString("key_id")]) { "accepted fact prefix disappeared after upgrade" }
                    val oldSequence = BigInteger(prefix.getString("sequence"))
                    val newSequence = BigInteger(next.getString("sequence"))
                    assertTrue("accepted fact prefix must not fall after upgrade", newSequence >= oldSequence)
                    if (newSequence == oldSequence) assertEquals(prefix.getString("tip_material_id"), next.getString("tip_material_id"))
                }
            }
            File(directory, name).writeText(value.toString())
        }
        fun awaitConnected() {
            await("VPN must be backed by libbox and selector readback") {
                val runtime = VpnRuntime.status.value
                runtime.phase == ConnectionPhase.CONNECTED && runtime.viewDigest == enrollment.status(profileID).value.viewDigest &&
                    routing.status(profileID).value.running
            }
        }
        fun connect() {
            compose.onNodeWithTag("tab-connection").performClick()
            val runtime = VpnRuntime.status.value
            val sameRuntime = when (runtime.phase) {
                ConnectionPhase.STARTING -> runtime.requestedProfileId == profileID
                ConnectionPhase.CONNECTED -> runtime.activeProfileId == profileID
                else -> false
            }
            if (!sameRuntime) {
                click("connection-toggle")
                // Consent is exercised on this disposable emulator's system UI.
                device.wait(Until.findObject(By.res("android:id/button1")), 3_000)?.click()
            }
            // The same profile can retain reconnect intent after an interrupted
            // test; a different active profile must use the normal switch button.
            awaitConnected()
        }
        fun business(): Boolean = runCatching {
            if (deployed) {
                val connection = URL(fixture.getString("target_url")).openConnection() as HttpsURLConnection
                connection.connectTimeout = 5_000
                connection.readTimeout = 10_000
                connection.instanceFollowRedirects = false
                try {
                    val bytes = connection.inputStream.use { input ->
                        val output = ByteArrayOutputStream()
                        val buffer = ByteArray(8192)
                        while (true) {
                            val count = input.read(buffer)
                            if (count < 0) break
                            output.write(buffer, 0, count)
                            check(output.size() <= 2 * 1024 * 1024) { "HTTPS fixture response exceeded its bound" }
                        }
                        output.toByteArray()
                    }
                    val hash = MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it.toInt() and 0xff) }
                    val valid = connection.responseCode == 200 && bytes.isNotEmpty() && hash == fixture.getString("target_sha256") &&
                        (connection.contentLengthLong < 0 || connection.contentLengthLong == bytes.size.toLong())
                    if (valid) File(directory, "demo-deployed-business.json").writeText(JSONObject()
                        .put("target", fixture.getString("target_url")).put("response_bytes", bytes.size).put("sha256", hash)
                        .put("tls_hostname_verified", true).put("ordinary_vpn_socket", true).toString())
                    return@runCatching valid
                } finally { connection.disconnect() }
            }
            Socket().use { socket ->
                socket.connect(InetSocketAddress(fixture.getString("target_ip"), fixture.getInt("target_port")), 3_000)
                socket.soTimeout = 3_000
                (tls.socketFactory.createSocket(socket, "demo.example", fixture.getInt("target_port"), false) as SSLSocket).use { stream ->
                    stream.sslParameters = stream.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
                    stream.startHandshake()
                    stream.outputStream.write("GET /demo-android-business HTTP/1.1\r\nHost: demo.example\r\nConnection: close\r\n\r\n".toByteArray())
                    val body = stream.inputStream.bufferedReader().readText()
                    body.startsWith("HTTP/1.0 200") && body.endsWith("demo-android-business")
                }
            }
        }.getOrElse {
            android.util.Log.w("LoomCertifiedFixture", "HTTPS failed: ${it.javaClass.simpleName}: ${it.message}")
            false
        }

        fun website() {
            if (!fixture.has("website_port")) return
            assertEquals(setOf("192.0.2.20"), InetAddress.getAllByName("control.loom").map { it.hostAddress }.toSet())
            val websiteCA = CertificateFactory.getInstance("X.509").generateCertificate(File(directory, "demo-website-root.pem").inputStream())
            val websiteTrust = KeyStore.getInstance(KeyStore.getDefaultType()).apply { load(null); setCertificateEntry("demo-website", websiteCA) }
            val websiteManagers = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(websiteTrust) }
            val password = File(directory, "demo-admin.password").readText().trim().toCharArray()
            val identity = KeyStore.getInstance("PKCS12").apply { File(directory, "demo-admin.p12").inputStream().use { load(it, password) } }
            val keyManagers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(identity, password) }
            password.fill('\u0000')
            val websiteTLS = SSLContext.getInstance("TLS").apply { init(keyManagers.keyManagers, websiteManagers.trustManagers, null) }
            val port = fixture.getInt("website_port")
            // This ordinary application socket is intentionally not VPN-protected:
            // the active VPN's exact website exclusion must leave it on underlay.
            Socket().use { socket ->
                socket.connect(InetSocketAddress("control.loom", port), 5_000)
                socket.soTimeout = 5_000
                (websiteTLS.socketFactory.createSocket(socket, "control.loom", port, false) as SSLSocket).use { stream ->
                    stream.sslParameters = stream.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
                    stream.startHandshake()
                    stream.outputStream.write("GET /api/control/ui/snapshot HTTP/1.1\r\nHost: control.loom:$port\r\nConnection: close\r\n\r\n".toByteArray())
                    val response = stream.inputStream.bufferedReader().readText()
                    assertTrue("website TLS did not reach authenticated control management: " + response.lineSequence().firstOrNull(), response.startsWith("HTTP/1.1 200") && response.contains("\"admin\":true"))
                }
            }
        }

        await("private join or protected restart must restore the certified profile") { enrollment.status(profileID).value.phase == EnrollmentPhase.READY }
        if (args.getString("demoInternetRanges") == "true") {
            val scopes = fixture.getJSONArray("scopes")
            fun choices() = routing.status(profileID).value.services.associate { it.serviceID to (it.policyID to it.enabled) }
            fun scopedBusiness(): Boolean = (0 until scopes.length()).all { index ->
                val target = scopes.getJSONObject(index)
                runCatching {
                    Socket().use { socket ->
                        val port = target.getInt("port")
                        socket.connect(InetSocketAddress(target.getString("host"), port), 3_000)
                        socket.soTimeout = 3_000
                        (tls.socketFactory.createSocket(socket, "demo.example", port, false) as SSLSocket).use { stream ->
                            stream.sslParameters = stream.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
                            stream.startHandshake()
                            stream.outputStream.write("GET /demo-scope HTTP/1.1\r\nHost: demo.example\r\nConnection: close\r\n\r\n".toByteArray())
                            val body = stream.inputStream.bufferedReader().readText()
                            body.startsWith("HTTP/1.0 200") && body.endsWith(target.getString("token"))
                        }
                    }
                }.getOrElse {
                    android.util.Log.w("LoomCertifiedFixture", "Scoped HTTPS failed: ${it.javaClass.simpleName}: ${it.message}")
                    false
                }
            }
            fun reportStep(name: String) {
                kotlinx.coroutines.runBlocking { HealthReporter(context, profileID).send() }
                mark(name)
                await("control must independently verify the signed report", 90) { File(directory, "$name.ack").isFile }
            }
            compose.onNodeWithTag("tab-configuration").performClick()
            for (index in 0 until scopes.length()) {
                val item = scopes.getJSONObject(index)
                val service = item.getString("service")
                val policy = item.getString("policy")
                click("service-policy-$service-$policy")
                await("selected policy persists for $service", 25) { choices()[service] == (policy to true) }
            }
            val initial = choices()
            assertEquals(3, initial.count { it.value.second })
            connect()
            await("all three scopes complete ordinary HTTPS on the real VPN", 45) { scopedBusiness() }
            reportStep("demo-ranges-initial.json")

            val international = scopes.getJSONObject(1)
            val service = international.getString("service")
            val alternative = international.getString("alternative")
            compose.onNodeWithTag("tab-configuration").performClick()
            click("service-policy-$service-$alternative")
            await("switching one service must retain the other saved choices") {
                choices() == initial + (service to (alternative to true)) &&
                    routing.status(profileID).value.currentPaths.size == 3
            }
            compose.onNodeWithTag("tab-connection").performClick()
            await("all three scopes remain usable after switching the international policy", 45) { scopedBusiness() }
            reportStep("demo-ranges-switched.json")

            compose.onNodeWithTag("tab-configuration").performClick()
            click("service-enabled-$service")
            await("disabling the scope retains its selection and the other active scopes") {
                choices() == initial + (service to (alternative to false)) &&
                    routing.status(profileID).value.currentPaths.size == 2
            }
            compose.onNodeWithTag("tab-connection").performClick()
            await("default Internet handles the disabled range target", 45) { scopedBusiness() }
            reportStep("demo-ranges-disabled.json")
            if (args.getString("demoTabletProfiles") == "true") {
                importInvitation("demo-android-tablet.loom-invite")
                await("file import creates a distinct viewed profile") {
                    catalog.state.value.viewedProfileId.let { it.isNotEmpty() && it != profileID }
                }
                val second = checkNotNull(catalog.state.value.viewed)
                await("second profile joins without stopping the first") {
                    enrollment.status(second.id).value.phase == EnrollmentPhase.READY
                }
                assertEquals(profileID, VpnRuntime.status.value.activeProfileId)
                val scope = scopes.getJSONObject(0)
                val serviceId = scope.getString("service")
                val policyId = scope.getString("policy")
                click("service-policy-$serviceId-$policyId")
                await("second profile persists its own policy") {
                    routing.status(second.id).value.services.any { it.serviceID == serviceId && it.policyID == policyId && it.enabled }
                }
                device.executeShellCommand("wm size 1280x800")
                try {
                    compose.onNodeWithTag("tab-connection").performClick()
                    compose.onNodeWithTag("tablet-switch-$profileID").assertIsOn()
                    compose.onNodeWithTag("tablet-switch-${second.id}").assertIsOff()
                    click("tablet-switch-${second.id}")
                    await("second profile must apply its real VPN before becoming active") {
                        VpnRuntime.status.value.activeProfileId == second.id && VpnRuntime.status.value.phase == ConnectionPhase.CONNECTED
                    }
                    compose.onNodeWithTag("path-profile-name").assertTextEquals(second.name)
                    compose.onNodeWithTag("tablet-switch-$profileID").assertIsOff()
                    compose.onNodeWithTag("tablet-switch-${second.id}").assertIsOn()
                    click("tablet-switch-${second.id}")
                    await("tablet switch clears the VPN and reconnect intent") {
                        VpnRuntime.status.value.phase == ConnectionPhase.DISCONNECTED && !VpnConnectionPreference(context).desiredConnected()
                    }
                } finally {
                    device.executeShellCommand("wm size 412x915")
                }
            } else {
                click("connection-toggle")
            }
            await("normal stop releases the emulator VPN") { VpnRuntime.status.value.phase == ConnectionPhase.DISCONNECTED }
            return
        }
        connect()
        if (deployed) {
            require(!independentServices)
            await("deployed runtime must confirm the authorized Scope") { routing.status(profileID).value.currentPaths.size == 1 }
            await("deployed nodes must deliver complete ordinary HTTPS") { business() }
            if (!automaticReports) kotlinx.coroutines.runBlocking { HealthReporter(context, profileID).send() }
            mark("demo-deployed-connected.json")
            await("controller must verify the deployed signed report", 120) {
                observeReport()
                File(directory, "demo-deployed-finish").isFile
            }
            click("connection-toggle")
            await("normal disconnect must release deployed VPN") { VpnRuntime.status.value.phase == ConnectionPhase.DISCONNECTED }
            if (!automaticReports) kotlinx.coroutines.runBlocking { HealthReporter(context, profileID).send() }
            mark("demo-deployed-stopped.json", connected = false)
            await("controller must verify deployed stopped report", 120) {
                observeReport()
                File(directory, "demo-deployed-stopped").isFile
            }
            return
        }
        website()
        if (args.getString("demoDNSRepair") == "true") {
            require(independentServices)
            await("domain probes must use the final exit resolver without client resolvers", 120) {
                routing.status(profileID).value.currentPaths.size == serviceCount &&
                    routing.status(profileID).value.currentPaths.all { it.state == "available" }
            }
            mark("demo-dns-before.json")
            val original = JSONObject(File(directory, "demo-dns-before.json").readText())
            val previous = enrollment.status(profileID).value.viewDigest
            await("controller must publish a named resource without client resolvers") {
                File(directory, "demo-dns-missing").isFile
            }
            compose.onNodeWithTag("tab-configuration").performClick()
            if (enrollment.status(profileID).value.phase != EnrollmentPhase.ERROR) click("refresh-config")
            await("failed runtime preparation must retain the newly accepted View") {
                val status = enrollment.status(profileID).value
                status.phase == EnrollmentPhase.ERROR && status.viewDigest.isNotEmpty() && status.viewDigest != previous &&
                    ManagedProfileStore(context, profileID).acceptedViewDigest() == status.viewDigest
            }
            assertTrue(enrollment.status(profileID).value.detail.contains("已加入"))
            assertTrue(enrollment.status(profileID).value.detail.contains("运行未就绪"))
            assertFalse(enrollment.status(profileID).value.canAbandonPending)
            assertTrue(VpnRuntime.status.value.activeProfileId.isEmpty())
            mark("demo-dns-failed.json", connected = false)
            if (args.getString("demoDNSRuntimeFailure") == "true") {
                // End the original reconnect intent before independently
                // exercising a startup failure and an explicit user retry.
                ContextCompat.startForegroundService(context,
                    Intent(context, LoomVpnService::class.java).setAction(LoomVpnService.ACTION_DISCONNECT))
                await("normal disconnect must clear reconnect intent") {
                    !VpnConnectionPreference(context).desiredConnected() &&
                        VpnRuntime.status.value.phase == ConnectionPhase.DISCONNECTED
                }
            }
            await("controller must repair the same device authorization") { File(directory, "demo-dns-repaired").isFile }
            compose.onNodeWithText("重新检查").performScrollTo().performClick()
            await("retry must sync the same accepted identity") { enrollment.status(profileID).value.phase == EnrollmentPhase.READY }
            if (args.getString("demoDNSRuntimeFailure") == "true") {
                compose.onNodeWithTag("tab-connection").performClick()
                click("connection-toggle")
                await("failed DoH startup must retain enrollment without an active VPN") {
                    VpnRuntime.status.value.phase == ConnectionPhase.ERROR && VpnRuntime.status.value.activeProfileId.isEmpty()
                }
                assertEquals(EnrollmentPhase.READY, enrollment.status(profileID).value.phase)
                mark("demo-dns-start-failed.json", connected = false)
                await("controller must restore the same encrypted resolver") { File(directory, "demo-dns-available").isFile }
            }
            connect()
            await("encrypted underlay DNS and final exit business must execute", 120) {
                routing.status(profileID).value.currentPaths.size == serviceCount &&
                    routing.status(profileID).value.currentPaths.all { it.state == "available" } && business()
            }
            mark("demo-dns-recovered.json")
            val recovered = JSONObject(File(directory, "demo-dns-recovered.json").readText())
            for (field in listOf("profile_id", "public_key_sha256", "platform", "authenticated_latch")) {
                assertEquals("DNS repair must preserve $field", original.get(field), recovered.get(field))
            }
            assertTrue(BigInteger(recovered.getString("report_sequence")) >= BigInteger(original.getString("report_sequence")))
            val latest = recovered.getJSONArray("high_water")
            val byKey = (0 until latest.length()).associate { latest.getJSONObject(it).getString("key_id") to latest.getJSONObject(it) }
            val earlier = original.getJSONArray("high_water")
            for (index in 0 until earlier.length()) {
                val old = earlier.getJSONObject(index)
                val next = checkNotNull(byKey[old.getString("key_id")])
                assertTrue(BigInteger(next.getString("sequence")) >= BigInteger(old.getString("sequence")))
            }
            await("controller must verify the repaired signed report") { File(directory, "demo-dns-finish").isFile }
            click("connection-toggle")
            await("normal stop must release the repaired VPN") { VpnRuntime.status.value.phase == ConnectionPhase.DISCONNECTED }
            await("controller must read the stopped signed report") { File(directory, "demo-dns-stopped").isFile }
            return
        }
        if (args.getString("demoBusinessUI") == "true") {
            require(independentServices)
            await("business rows must retain each actual authorized target", 120) {
                val rows = routing.status(profileID).value.businessEvidence
                rows.size == 3 && rows.count { it.scope == "service:demo-service" && it.result == "available" && it.current } == 2 &&
                    rows.singleOrNull { it.scope == "service:demo-service-b" }?.let {
                        it.result == "unavailable" && !it.current && it.observedAt.isNotBlank() && it.validUntil.isNotBlank()
                    } == true
            }
            assertTrue("other Service must still carry actual HTTPS", business())
            val rows = routing.status(profileID).value.businessEvidence
            for (tab in listOf("tab-connection", "tab-diagnostics")) {
                compose.onNodeWithTag(tab).performClick()
                rows.forEach { row ->
                    val parent = hasAnyAncestor(hasTestTag("business-target-${row.scope}-${row.target}"))
                    compose.onNode(parent and hasText(row.target)).performScrollTo().assertIsDisplayed()
                    for ((label, original) in listOf("采样" to row.observedAt, "有效至" to row.validUntil)) {
                        val utc = Instant.parse(original).atOffset(ZoneOffset.UTC)
                        val full = hasText("$label：$original") or hasText("$label $original", substring = true)
                        val compact = hasText("${utc.toLocalDate()} UTC", substring = true) and
                            hasText("$label ${DateTimeFormatter.ISO_LOCAL_TIME.format(utc)}", substring = true)
                        compose.onNode(parent and (full or compact)).performScrollTo().assertIsDisplayed()
                    }
                    val expected = if (row.current) {
                        hasText("当前目标观测：可用") or hasText("当前可用")
                    } else {
                        hasText("历史目标观测：不可用 · 当前结果未知") or hasText("历史不可用 · 当前未知")
                    }
                    compose.onNode(parent and expected).performScrollTo().assertIsDisplayed()
                }
            }
            assertEquals(ConnectionPhase.CONNECTED, VpnRuntime.status.value.phase)
            val values = JSONArray()
            rows.forEach { row ->
                values.put(JSONObject().put("scope", row.scope).put("target", row.target).put("candidate", row.candidate)
                    .put("network_generation", row.networkGeneration).put("result", row.result).put("observed_at", row.observedAt)
                    .put("valid_until", row.validUntil).put("current", row.current))
            }
            File(directory, "demo-business-ui.json").writeText(JSONObject().put("rows", values)
                .put("view_digest", enrollment.status(profileID).value.viewDigest).put("phase", VpnRuntime.status.value.phase.name).toString())
            await("controller must read actual business observations and UI", 120) { File(directory, "demo-business-ui-finish").isFile }
            compose.onNodeWithTag("tab-connection").performClick()
            click("connection-toggle")
            await("normal disconnect must release the VPN") { VpnRuntime.status.value.phase == ConnectionPhase.DISCONNECTED }
            assertTrue("normal stop must leave no current business health", routing.status(profileID).value.businessEvidence.none { it.current })
            await("controller must read the signed stopped report") { File(directory, "demo-business-ui-stopped").isFile }
            return
        }
        args.getString("demoResourceStep")?.let { step ->
            require(step in setOf("refresh", "restart", "recovery"))
            await("resource sample must follow the actual authorized selector") {
                routing.status(profileID).value.currentPaths.size == serviceCount
            }
            if (step == "recovery") {
                assertFalse("stopped first hop unexpectedly carried business", business())
                mark("demo-resource-failed.json")
                await("controller must restore the same first-hop execution inputs") {
                    File(directory, "demo-resource-restored").isFile
                }
                await("restored first hop must carry real application HTTPS") { business() }
                mark("demo-resource-recovered.json")
            } else {
                await("first hop must carry real application HTTPS") { business() }
                mark("demo-resource-$step.json")
                if (step == "refresh") {
                    val previous = enrollment.status(profileID).value.viewDigest
                    await("controller must publish unrelated configuration") {
                        File(directory, "demo-resource-refresh").isFile
                    }
                    compose.onNodeWithTag("tab-configuration").performClick()
                    click("refresh-config")
                    await("unrelated View must be accepted and applied") {
                        enrollment.status(profileID).value.viewDigest != previous &&
                            routing.status(profileID).value.currentPaths.size == serviceCount
                    }
                    compose.onNodeWithTag("tab-connection").performClick()
                    awaitConnected()
                    await("unrelated refresh must preserve authorized HTTPS") { business() }
                    mark("demo-resource-refreshed.json")
                }
            }
            // The normal report loop runs once a minute, after actual sampling
            // and loaded-component measurement. Allow a complete next cycle.
            await("controller must independently verify original resource reports", 120) {
                File(directory, "demo-resource-finish-$step").isFile
            }
            click("connection-toggle")
            await("normal disconnect must release the VPN") { VpnRuntime.status.value.phase == ConnectionPhase.DISCONNECTED }
            await("controller must read the signed stopped report") {
                File(directory, "demo-resource-stopped-$step").isFile
            }
            return
        }
        if (!resume) {
            if (independentServices) {
                await("only the failing Service must be rejected", 120) {
                    val paths = routing.status(profileID).value.currentPaths
                    paths.size == 1 && paths.single().service == "service:demo-service" && paths.single().state == "available"
                }
                assertTrue("other Service must still carry actual HTTPS", business())
                mark("demo-partial.json")
                await("controller must verify the independent signed outcomes") { File(directory, "demo-restored").isFile }
                await("failed Service must recover after observation expiry", 120) {
                    val paths = routing.status(profileID).value.currentPaths
                    paths.size == 2 && paths.all { it.state == "available" }
                }
            }
            await("authorized path must be consumed after protected restart") {
                routing.status(profileID).value.currentPaths.size == serviceCount
            }
            val path = routing.status(profileID).value.currentPaths.first()
            assertEquals("demo-exit", path.finalExit)
            assertEquals(listOf("demo-exit"), path.serverChain)
            if (!independentServices) assertEquals("unknown", path.state)
            // Runtime/selector readiness precedes a real business result. Wait
            // for that result within the fixture deadline; never synthesize it.
            await("real application TLS must traverse the VPN") { business() }
            if (args.getString("demoBlockedReport") == "true") {
                mark("demo-report-ready.json")
                await("controller must pause the authenticated control") { File(directory, "demo-report-paused").isFile }
                val sender = CoroutineScope(SupervisorJob() + Dispatchers.IO)
                try {
                    fun reportSequence() = JSONObject(checkNotNull(ManagedProfileStore(context, profileID).state()).decodeToString())
                        .getString("report_sequence").toLong()
                    val beforeReport = reportSequence()
                    val reportFailure = AtomicReference<Throwable?>()
                    val sending = sender.launch {
                        runCatching { HealthReporter(context, profileID).send() }.onFailure(reportFailure::set)
                    }
                    await("report sequence must be durably reserved before the network wait", 45) {
                        reportFailure.get()?.let { throw AssertionError("report sender failed before the network wait", it) }
                        reportSequence() > beforeReport
                    }
                    Thread.sleep(1_000)
                    assertTrue("report must still be waiting on the stopped control", sending.isActive)
                    click("connection-toggle")
                    await("control network wait must not block normal disconnect", 10) {
                        VpnRuntime.status.value.phase == ConnectionPhase.DISCONNECTED
                    }
                    assertTrue("disconnect must finish before the blocked request", sending.isActive)
                    File(directory, "demo-report-disconnected.json").writeText("true")
                    await("controller must verify the stopped signed report after resuming") { File(directory, "demo-report-resumed").isFile }
                } finally {
                    sender.cancel()
                }
                connect()
                await("reconnected Service must carry real HTTPS") { business() }
            }
            val previous = enrollment.status(profileID).value.viewDigest
            mark("demo-allowed.json")
            await("formal control must publish withdrawal") { File(directory, "demo-withdrawn").isFile }
            compose.onNodeWithTag("tab-configuration").performClick()
            click("refresh-config")
            await("accepted withdrawal must replace the encrypted LKG") {
                enrollment.status(profileID).value.phase == EnrollmentPhase.READY &&
                    enrollment.status(profileID).value.viewDigest != previous &&
                    routing.status(profileID).value.currentPaths.isEmpty()
            }
            compose.onNodeWithTag("tab-connection").performClick()
            awaitConnected()
        }
        assertTrue("withdrawal left a selectable path", routing.status(profileID).value.currentPaths.isEmpty())
        website()
        assertFalse("withdrawn target remained reachable through the running VPN", business())
        mark(if (resume) "demo-restarted.json" else "demo-revoked.json")
        if (resume) {
            val previous = enrollment.status(profileID).value.viewDigest
            await("formal control must publish reauthorization") { File(directory, "demo-regranted").isFile }
            compose.onNodeWithTag("tab-configuration").performClick()
            click("refresh-config")
            await("new permission must replace the withdrawn LKG") {
                enrollment.status(profileID).value.phase == EnrollmentPhase.READY &&
                    enrollment.status(profileID).value.viewDigest != previous &&
                    routing.status(profileID).value.services.size == serviceCount
            }
            val services = routing.status(profileID).value.services
            assertTrue("reauthorization must wait for a new client choice", services.all { it.policyID.isEmpty() })
            assertTrue(routing.status(profileID).value.currentPaths.isEmpty())
            assertFalse("reauthorization silently restored business", business())
            for (service in services) {
                click("service-policy-${service.serviceID}-${service.options.first().id}")
                await("explicit policy choice must reach its selector") {
                    routing.status(profileID).value.currentPaths.any { it.service.endsWith(":" + service.serviceID) }
                }
            }
            compose.onNodeWithTag("tab-connection").performClick()
            awaitConnected()
            assertEquals("demo-exit", routing.status(profileID).value.currentPaths.first().finalExit)
            await("reauthorization did not restore real VPN business") { business() }
            mark("demo-regranted.json")
        }
        // The controller reads the private signed report before allowing exit.
        await("private control report readback must finish") { File(directory, if (resume) "demo-resume-finish" else "demo-finish").isFile }
        click("connection-toggle")
        await("normal disconnect must release the VPN") { VpnRuntime.status.value.phase == ConnectionPhase.DISCONNECTED }
        if (args.getString("demoAwaitStoppedReport") == "true") {
            // Keep the ordinary app process alive until the controller has
            // independently read the signed stop result from the real daemon.
            await("private stopped report readback must finish") {
                File(directory, if (resume) "demo-resume-stop-readback" else "demo-stop-readback").isFile
            }
        }
    }
}
