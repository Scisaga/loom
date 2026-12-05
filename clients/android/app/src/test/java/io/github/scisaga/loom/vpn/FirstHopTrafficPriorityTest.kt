package io.github.scisaga.loom.vpn

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class FirstHopTrafficPriorityTest {
    @Test
    fun onlyAStableCounterComparisonCanMakeTheSelectedEntrancesIdle(): Unit = runBlocking {
        val priority = FirstHopTrafficPriority(30_000)
        val profile = Any()
        var reads = 0
        suspend fun check(at: Long, counters: RoutedTraffic?, generation: String = "demo-network") =
            priority.prioritize(profile, generation, at) { reads++; counters }

        assertTrue(check(0, RoutedTraffic(1, 2)))
        assertTrue(check(15_000, RoutedTraffic(1, 2)))
        assertEquals(1, reads)
        assertFalse(check(30_000, RoutedTraffic(1, 2)))
        assertTrue(check(60_000, RoutedTraffic(1, 3)))
        assertFalse(check(90_000, RoutedTraffic(1, 3)))
        assertTrue(check(120_000, RoutedTraffic(0, 0)))
        assertTrue(check(121_000, RoutedTraffic(0, 0), "demo-next-network"))
        assertEquals(6, reads)
    }

    @Test
    fun unavailableReadAndProfileReplacementKeepPriorityAndDoNotCreateAnExtraPoll(): Unit = runBlocking {
        val priority = FirstHopTrafficPriority(30_000)
        val profile = Any()
        val totals = RoutedTraffic(0, 0)
        assertTrue(priority.prioritize(profile, "demo-network", 0) { totals })
        assertFalse(priority.prioritize(profile, "demo-network", 30_000) { totals })
        assertTrue(priority.prioritize(profile, "demo-network", 60_000) { null })
        assertTrue(priority.prioritize(profile, "demo-network", 75_000) { error("counter read happened too early") })
        assertTrue(priority.prioritize(Any(), "demo-network", 76_000) { totals })
    }
}
