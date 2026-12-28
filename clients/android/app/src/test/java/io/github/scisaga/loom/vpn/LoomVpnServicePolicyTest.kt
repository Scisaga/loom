package io.github.scisaga.loom.vpn

import android.app.Service
import android.content.Intent
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class LoomVpnServicePolicyTest {
    @Test
    fun captureUsesOnlyTheOrderedNativePrefixes() {
        val routes = mutableListOf<Pair<String, Int>>()
        fun install(ranges: String) = forEachCaptureRoute(ranges) { address, bits -> routes += address to bits }
        install("")
        assertEquals(0, routes.size)
        install("198.51.100.0/26\n198.51.100.128/25\n2001:db8:1:0:8000::/65")
        assertEquals(listOf("198.51.100.0" to 26, "198.51.100.128" to 25, "2001:db8:1:0:8000::" to 65), routes)
        routes.clear()
        install("2001:db8::1/128")
        assertEquals(listOf("2001:db8::1" to 128), routes)
        for (invalid in listOf("192.0.2.1", "/32", "192.0.2.1/", "192.0.2.1/32/1")) {
            assertThrows(IllegalArgumentException::class.java) { install(invalid) }
        }
        assertEquals(1, routes.size)
    }

    @Test
    fun connectedRequestIsRestartedAfterProcessReclaim() {
        assertEquals(Service.START_STICKY, vpnServiceRestartMode(desiredConnected = true))
    }

    @Test
    fun explicitDisconnectIsNotRestarted() {
        assertEquals(Service.START_NOT_STICKY, vpnServiceRestartMode(desiredConnected = false))
    }

    @Test
    fun disconnectActionFollowsAndroidAlwaysOnPolicy() {
        assertEquals(true, shouldOfferAppDisconnect(alwaysOn = false))
        assertEquals(false, shouldOfferAppDisconnect(alwaysOn = true))
    }

    @Test
    fun bootAndUpgradeRestoreOnlyAnAuthorizedRequestedConnection() {
        assertEquals(true, shouldRestoreVpn(Intent.ACTION_BOOT_COMPLETED, true, true))
        assertEquals(true, shouldRestoreVpn(Intent.ACTION_MY_PACKAGE_REPLACED, true, true))
        assertEquals(false, shouldRestoreVpn(Intent.ACTION_BOOT_COMPLETED, false, true))
        assertEquals(false, shouldRestoreVpn(Intent.ACTION_BOOT_COMPLETED, true, false))
        assertEquals(false, shouldRestoreVpn("unexpected", true, true))
    }

    @Test
    fun reconnectAfterCommittedFailureCannotReuseTheFailedBoxWhenUiProjectsStarting() {
        assertEquals(true, canReuseVpnRuntime(true, true, true, ConnectionPhase.STARTING))
        assertEquals(true, canReuseVpnRuntime(true, true, true, ConnectionPhase.CONNECTED))
        // Fail-closed commit invalidates the managed runtime before releasing
        // the locks. A new CONNECT projecting STARTING must create a new Box.
        assertEquals(false, canReuseVpnRuntime(true, true, false, ConnectionPhase.STARTING))
        assertEquals(false, canReuseVpnRuntime(true, true, true, ConnectionPhase.ERROR))
    }
}
