package io.github.scisaga.loom

import io.github.scisaga.loom.route.RoutePathStatus
import io.github.scisaga.loom.route.RouteStatus
import io.github.scisaga.loom.route.ServicePolicyStatus
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.json.JSONObject
import java.time.Instant

class RoutePathPresentationTest {
    @Test
    fun directAndRelayedChainsStayOrderedWithoutInventingHopEvidence() {
        val direct = path("svc:web", "direct", emptyList())
        val relayed = path("decl:best-egress", "cand:relay", listOf("demo-entry", "demo-exit"))

        assertEquals("本机 → 目标地址（Direct）", displayRouteChain(direct.serverChain, direct.finalExit))
        assertEquals("本机 → demo-entry → demo-exit → 目标地址", displayRouteChain(relayed.serverChain, relayed.finalExit))
        assertEquals("web", displayRouteService(direct.service))
        assertEquals("relay", displayRouteCandidate(relayed.candidate))
        assertEquals("可用", displayRouteState(relayed.state))
    }

    @Test
    fun localExitAndDirectRemainSeparateWithTheSameEmptyChain() {
        val direct = path("service:demo-web", "demo-direct", emptyList())
        val local = direct.copy(service = "service:demo-api", candidate = "demo-local", finalExit = "demo-hybrid")
        val summaries = summarizeRoutePaths(listOf(direct, local))

        assertEquals(2, summaries.size)
        assertEquals("本机 → 目标地址（Direct）", summaries[0].chainLabel)
        assertEquals("本机（出口 demo-hybrid）→ 目标地址", summaries[1].chainLabel)
    }

    @Test
    fun trafficSnapshotShowsDirectionalBytesForTheCurrentPolicy() {
        val now = Instant.parse("2030-01-01T00:00:00Z")
        val view = RouteStatus(running = true, fixedExits = mapOf("internet:demo-api" to "demo-exit"),
            services = listOf(ServicePolicyStatus("demo-api", "demo-api", "demo-policy", emptyList(), scopedInternet = true)))
        val path = """{"service_id":"demo-api","policy_id":"demo-policy","final_exit":"demo-exit",
            "first_resource":"demo-wg","nodes":["demo-relay","demo-exit"],"state":"active","connections":1,
            "download":"1048576","upload":"1024","reinjected":"0"}"""
        val bytes = JSONObject("""{"observed_at":${now.toEpochMilli()},"paths":[$path,${path.replace("demo-policy", "demo-other")}]}""")
        val resources = mapOf("demo-wg" to "wireguard")
        val row = checkNotNull(projectPathTraffic(bytes, now, "demo-client", resources)).pathsFor("internet:demo-api", view).single()
        assertEquals(listOf("demo-relay", "demo-exit"), row.nodes)
        assertEquals("1 MiB", pathByteCount(row.download))
        assertEquals("1 KiB", pathByteCount(row.upload))
        assertNull(projectPathTraffic(bytes, now.plusSeconds(60), "demo-client", resources))
    }

    private fun path(service: String, candidate: String, chain: List<String>) = RoutePathStatus(
        service = service,
        candidate = candidate,
        serverChain = chain,
        finalExit = chain.lastOrNull() ?: "direct",
        state = "available",
        updatedAt = "2030-01-01T00:00:00Z",
    )
}
