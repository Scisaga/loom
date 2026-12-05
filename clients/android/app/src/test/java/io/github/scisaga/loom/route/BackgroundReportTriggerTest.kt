package io.github.scisaga.loom.route

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class BackgroundReportTriggerTest {
    @Test
    fun freshSamplesOfTheSameOutcomeWaitForTheHeartbeat() {
        val prior = samples(sample(10_000, "available"))
        assertFalse(resourceObservationOutcomeChanged(prior, samples(sample(20_000, "available"))))
        assertFalse(resourceObservationOutcomeChanged(prior, samples(sample(9_000, "unavailable"))))
        assertTrue(resourceObservationOutcomeChanged(prior, samples(sample(20_000, "unavailable"))))
        val failure = samples(sample(20_000, "unavailable"))
        assertFalse(resourceObservationOutcomeChanged(failure, samples(sample(30_000, "unavailable"))))
        assertTrue(resourceObservationOutcomeChanged(failure, samples(sample(30_000, "available"))))
        assertTrue(resourceObservationOutcomeChanged(prior, samples(sample(30_000, "available", "demo-next-network"))))
        assertTrue(resourceObservationOutcomeChanged(byteArrayOf(), prior))
    }

    @Test
    fun reportConfirmationTracksActualChoicesAndIgnoresPresentation() {
        val access = AppliedSelector("access", "demo-route", listOf("demo-node"), "demo-exit", "available", policyID = "demo-policy")
        val route = AppliedRoute(mapOf("demo-service" to "demo-policy"), listOf(access))
        val chosen = access.copy(targets = mapOf("demo.example:443" to "demo-other-route"))
        fun confirmation(application: AppliedRoute, actual: AppliedSelector = access, view: String = "demo-view") =
            application.confirmedReport(view, setOf(access.selector), mapOf(actual.selector to actual.candidate),
                mapOf(actual.selector to actual.targets), mapOf(actual.selector to actual.policyID), mapOf(actual.selector to actual.choices))

        val first = confirmation(route)
        assertTrue(first.complete)
        assertEquals(first, confirmation(route.copy(selectors = listOf(access.copy(state = "unknown")))))
        assertNotEquals(first, confirmation(route.copy(selectors = listOf(chosen)), chosen))
        assertNotEquals(first, confirmation(route, view = "demo-other-view"))
        val pending = confirmation(route.copy(selectors = listOf(chosen)))
        assertFalse(pending.complete)
        assertTrue(pending.scopes.isEmpty())
    }

    private fun samples(vararg values: JSONObject): ByteArray = JSONObject().put("observations", JSONArray(values.toList()))
        .toString().encodeToByteArray()

    private fun sample(at: Long, result: String, generation: String = "demo-network"): JSONObject = JSONObject()
        .put("network_generation", generation).put("resource_id", "demo-resource").put("target", "demo.example:443")
        .put("spec_digest", "demo-spec").put("observed_at", at).put("result", result)
}
