package io.github.scisaga.loom.route

import io.github.scisaga.loom.enrollment.ManagedProfile
import io.github.scisaga.loom.enrollment.ServiceProbeTargets
import org.junit.Assert.assertSame
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant

class BusinessEvidencePresentationTest {
    private val now = Instant.parse("2030-01-01T00:00:20Z")
    private val targets = mapOf("service:demo-a" to listOf("https://web.example/"), "service:demo-b" to listOf("https://api.example/"))
    private val candidates = mapOf("demo-a" to "service:demo-a", "demo-b" to "service:demo-b")
    private fun sample(candidate: String, result: String) = RouteBusinessStatus(
        scope = candidates.getValue(candidate),
        target = targets.getValue(candidates.getValue(candidate)).single(),
        candidate = candidate,
        networkGeneration = "demo-network",
        result = result,
        observedAt = "2030-01-01T00:00:00Z",
        validUntil = "2030-01-01T00:00:30Z",
        metricMillis = if (result == "available") 123 else null,
    )

    @Test
    fun selectorCredentialsBelongToTheExactPreparedConfig() {
        fun config(secret: String) = """{"experimental":{"clash_api":{"external_controller":"127.0.0.1:61800","secret":"$secret"}}}"""
        val profile = ManagedProfile("demo-device", "Demo", "demo-view", "[]", config("demo-first"), "[]", "demo-record")
        assertSame(profile.selectorConfig, profile.selectorConfig)
        val replacement = profile.copy(config = config("demo-second"))
        assertEquals("demo-second", replacement.selectorConfig.secret)
        assertEquals("demo-first", profile.selectorConfig.secret)
    }

    @Test
    fun visibleStatusUsesTheLatestClockAndKeepsRuntimeUpdatesLight() {
        val profile = ManagedProfile("demo-device", "Demo", "demo-view", "[]", "{}", """[{"id":"demo-a"}]""", "demo-record",
            businessProbeTargets = listOf(ServiceProbeTargets("demo-service", listOf("https://web.example/"))),
            serviceCatalog = """[{"id":"demo-service","name":"Demo","kind":"internet"}]""",
            policyCatalog = """[{"id":"demo-policy","service_id":"demo-service","name":"Demo policy","action":"allow"}]""")
        val samples = """[{"scope":"access","action":"https_request","target":"https://web.example/","candidate_id":"demo-a","network_generation":"demo-network","result":"available","observed_at":"2030-01-01T00:00:00Z","valid_until":"2030-01-01T00:00:30Z"}]"""
        val display = RoutePresentation(profile.routeCatalog,profile.routeCatalog,mapOf("demo-service" to "demo-policy"),null,emptyMap(),mapOf("access" to "demo-a"),"demo-network",samples)
        val raw = RouteStatus(available = true, running = true, presentation = display)
        assertTrue(raw.running && raw.services.isEmpty() && raw.businessEvidence.isEmpty())
        val first = display.render(raw,now)
        assertTrue(first.available && first.businessEvidence.single().current)
        assertEquals("demo-policy", first.services.single().policyID)
        assertFalse(display.render(raw,now.plusSeconds(15)).businessEvidence.single().current)
        assertTrue(display.copy(samples = null).render(raw,now).businessEvidence.isEmpty())
    }

    @Test
    fun failedScopeRetainsOriginalEvidenceWhileOtherSelectedServiceWorks() {
        val values = projectBusinessEvidence(targets, candidates, mapOf("service:demo-a" to "demo-a"),
            listOf(sample("demo-a", "available"), sample("demo-b", "unavailable")), "demo-network", now, true)
        assertEquals(2, values.size)
        assertTrue(values[0].current)
        assertTrue(values[0].currentAt(now))
        assertFalse(values[0].currentAt(Instant.parse(values[0].validUntil)))
        assertEquals(123L, values[0].metricMillis)
        assertEquals("unavailable", values[1].result)
        assertEquals("2030-01-01T00:00:00Z", values[1].observedAt)
        assertEquals("2030-01-01T00:00:30Z", values[1].validUntil)
        assertFalse(values[1].current)
    }

    @Test
    fun missingExpiredForeignOrRevokedSamplesCannotCreateCurrentSuccess() {
        val selected = mapOf("service:demo-a" to "demo-a", "service:demo-b" to "demo-b")
        val a = sample("demo-a", "available")
        for (rows in listOf(emptyList(), listOf(a.copy(target = "https://other.example/")),
            listOf(a.copy(networkGeneration = "demo-other")), listOf(a.copy(candidate = "demo-revoked")),
            listOf(a.copy(observedAt = "2030-01-01T00:00:21Z")), listOf(a.copy(validUntil = now.toString())))) {
            val values = projectBusinessEvidence(targets, candidates, selected, rows, "demo-network", now, true)
            assertFalse(values.any { it.current })
            assertEquals("unknown", values[1].result)
        }
        val stopped = projectBusinessEvidence(targets, candidates, selected, listOf(a), "demo-network", now, false)
        assertFalse(stopped.any { it.current })
        assertEquals(a.observedAt, stopped[0].observedAt)
    }

    @Test
    fun selectedCandidateHasPriorityAndAmbiguousSameTimeDoesNotChooseWinner() {
        val alternate = candidates + ("demo-alt" to "service:demo-a")
        val a = sample("demo-a", "available")
        val newer = a.copy(candidate = "demo-alt", result = "unavailable", observedAt = "2030-01-01T00:00:10Z", metricMillis = null)
        val selected = projectBusinessEvidence(targets, alternate, mapOf("service:demo-a" to "demo-a"),
            listOf(newer, a), "demo-network", now, true)
        assertEquals(a.candidate, selected[0].candidate)
        assertTrue(selected[0].current)
        val conflict = projectBusinessEvidence(targets, alternate, emptyMap(), listOf(a, a.copy(result = "unavailable", metricMillis = null)), "demo-network", now, true)
        assertEquals("unknown", conflict[0].result)
        assertFalse(conflict[0].current)
        assertEquals(selected, projectBusinessEvidence(targets.toSortedMap(compareByDescending { it }), alternate, mapOf("service:demo-a" to "demo-a"), listOf(a, newer), "demo-network", now, true))
    }
}
