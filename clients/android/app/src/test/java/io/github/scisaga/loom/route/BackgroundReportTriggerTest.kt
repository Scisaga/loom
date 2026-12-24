package io.github.scisaga.loom.route

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class BackgroundReportTriggerTest {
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
}
