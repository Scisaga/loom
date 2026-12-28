package io.github.scisaga.loom.vpn

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class TunRoutesTest {
    private val routes = listOf(TunRoute("198.51.100.0", "192.0.2.1"), TunRoute("2001:db8:1::", "2001:db8::1"))

    @Test
    fun bothFamiliesMustBeReadyInTheSameCheck() = runTest {
        val host = JSONObject(
            """{"inbounds":[{"type":"tun","address":["2001:db8::1/126","192.0.2.1/30"]}],
                "dns":{"fakeip":{"enabled":true,"inet4_range":"198.51.100.0/24","inet6_range":"2001:db8:1::/64"}}}""",
        )
        assertEquals(routes, mappedTunRoutes(host))
        assertTrue(awaitTunRoutes(mappedTunRoutes(JSONObject())) { error("no pool") })
        var installed = setOf(routes.first())
        val ready = async { awaitTunRoutes(routes) { it in installed } }
        runCurrent()
        assertFalse(ready.isCompleted)
        installed = setOf(routes.last())
        advanceTimeBy(100)
        assertFalse(ready.isCompleted)
        installed = routes.toSet()
        advanceUntilIdle()
        assertTrue(ready.await())
    }

    @Test
    fun aStoppedOrTimedOutTunnelCannotResumeReading() = runTest {
        var checks = 0
        val waiting = async { awaitTunRoutes(routes) { checks++; false } }
        runCurrent()
        assertTrue(checks > 0)
        waiting.cancelAndJoin()
        val stopped = checks
        advanceUntilIdle()
        assertEquals(stopped, checks)
        assertFalse(awaitTunRoutes(routes) { checks++; false })
        assertTrue(checks - stopped in 2..40)
    }
}
