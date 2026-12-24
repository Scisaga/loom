package io.github.scisaga.loom.route

import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class MeasurementSelectionTest {
    @Test
    fun reservedReadbackSkipsOnlyTheImmediateCheckAndAlwaysReleases() = runBlocking {
        val io = Mutex()
        val owner = Any()
        assertTrue(io.tryLock(owner))
        assertEquals("demo-result", io.withSelectorTurn(owner, { error("duplicate check") }) {
            assertTrue(io.holdsLock(owner))
            "demo-result"
        })
        assertFalse(io.isLocked)
        assertTrue(io.tryLock(owner))
        val failure = runCatching {
            io.withSelectorTurn(owner, { error("duplicate check") }) { throw SelectionSuperseded() }
        }
        assertTrue(failure.exceptionOrNull() is SelectionSuperseded)
        assertFalse(io.isLocked)
        launch {
            assertTrue(io.tryLock(owner))
            cancel()
            io.withSelectorTurn(owner, { error("duplicate check") }) { error("cancelled read") }
        }.join()
        assertFalse(io.isLocked)
    }

    @Test
    fun waitingForReadbackRequiresFreshOwnershipBeforeIO() = runBlocking {
        val io = Mutex()
        val previous = Any()
        val owner = Any()
        assertTrue(io.tryLock(previous))
        assertFalse(io.tryLock(owner))
        var checked = false
        val waiter = launch(start = CoroutineStart.UNDISPATCHED) {
            val failure = runCatching {
                io.withSelectorTurn(owner, {
                    checked = true
                    throw SelectionSuperseded()
                }) { error("superseded read") }
            }
            assertTrue(failure.exceptionOrNull() is SelectionSuperseded)
        }
        assertFalse(checked)
        io.unlock(previous)
        waiter.join()
        assertTrue(checked)
        assertFalse(io.isLocked)
    }

    private val first = AppliedSelector("internet:demo-movie", "demo-a", emptyList(), "demo-exit",
        targets = mapOf("demo-host" to "demo-a"), policyID = "demo-film",
        choices = mapOf("demo-a" to mapOf("first_resource_id" to "demo-resource")))
    private val second = AppliedSelector("node:demo-node", "demo-b", emptyList(), "demo-node", policyID = "demo-private")
    private val route = AppliedRoute(mapOf("demo-movie" to "demo-film", "demo-node" to "demo-private"),
        listOf(first, second), enabledInternetServices = setOf("demo-movie"))
    private val off = "internet:demo-off"
    private val disabled = route.copy(choices = route.choices + ("demo-off" to "demo-saved"), blockedScopes = listOf(off),
        blockedPolicies = mapOf(off to ""))
    private val actual = disabled.execution().associateBy { it.selector }
    private val revisions = actual.keys.associateWith { "demo-revision" }

    @Test
    fun disabledStillNeedsRealRejectButDoesNotStartRecovery() {
        assertTrue(disabled.unavailableScopes.isEmpty())
        assertEquals(listOf(off), disabled.copy(enabledInternetServices = setOf("demo-movie", "demo-off")).unavailableScopes)
        assertEquals(listOf(off), disabled.copy(blockedPolicies = mapOf(off to "demo-saved")).unavailableScopes)
        assertEquals(listOf(off), disabled.copy(enabledInternetServices = null).unavailableScopes)
        assertEquals(listOf(second.selector), disabled.copy(blockedScopes = listOf(off, second.selector)).unavailableScopes)
        assertTrue(disabled.copy(choices = disabled.choices - "demo-node",
            blockedScopes = listOf(off, second.selector)).unavailableScopes.isEmpty())
        assertEquals("reject", actual.getValue(off).candidate)
        assertFalse(matches(current = actual - off))
        assertFalse(matches(current = actual + (off to first.copy(selector = off))))
    }

    private fun matches(proposed: AppliedRoute = disabled, current: Map<String, AppliedSelector> = actual,
        observed: Map<String, String> = revisions) =
        proposed.matchesConfirmedSelection(actual.keys, revisions, current.mapValues { it.value.candidate },
            current.mapValues { it.value.targets }, current.mapValues { it.value.policyID },
            current.mapValues { it.value.choices }, observed)

    @Test
    fun completeReadOnlyCheckRequiresExactRevisionAndAllExecutionFields() {
        assertTrue(matches())
        assertTrue(matches(disabled.copy(selectors = listOf(first.copy(state = "available"), second))))
        for (changed in listOf(first.copy(candidate = "demo-other"), first.copy(targets = emptyMap()),
            first.copy(policyID = "demo-different"), first.copy(choices = emptyMap()))) {
            assertFalse(matches(current = actual + (first.selector to changed)))
        }
        assertFalse(matches(observed = revisions + (second.selector to "demo-new-revision")))
        assertFalse(matches(observed = revisions - first.selector))
        assertFalse(matches(observed = revisions + (first.selector to "")))
        assertFalse(matches(disabled.copy(selectors = listOf(first.copy(forceCAS = true), second))))
        assertFalse(matches(disabled.copy(selectors = listOf(first, first, second))))
        assertFalse(matches(disabled.copy(selectors = listOf(first))))
        assertFalse(matches(disabled.copy(enabledInternetServices = setOf("demo-movie", "demo-off"))))
    }
}
