package io.github.scisaga.loom

import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import io.github.scisaga.loom.route.RouteBusinessStatus
import io.github.scisaga.loom.route.currentAt
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test
import java.time.Instant

@OptIn(ExperimentalCoroutinesApi::class)
class BusinessEvidenceTimeTest {
    private val start = Instant.parse("2030-01-01T00:00:00Z")

    private fun sample(ms: Long) = RouteBusinessStatus(
        "service:demo-test", "https://demo.example/", current = true,
        observedAt = start.toString(), validUntil = start.plusMillis(ms).toString(),
    )

    @Test
    fun stoppedRowsSkipDeadlinesAndResumeWithTheCurrentTime() = runTest {
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        try {
            val owner = object : LifecycleOwner {
                override val lifecycle = LifecycleRegistry.createUnsafe(this)
            }
            val rows = listOf(sample(3000), sample(1000), sample(2000), sample(3000),
                sample(2700).copy(current = false), sample(2600).copy(validUntil = "invalid"))
            val reads = mutableListOf<Long>()
            val shown = mutableListOf<Instant>()
            owner.lifecycle.currentState = Lifecycle.State.CREATED
            val job = launch {
                owner.lifecycle.followEvidenceTime(rows, {
                    reads.add(currentTime)
                    start.plusMillis(currentTime)
                }) { shown.add(it) }
            }
            runCurrent()
            assertEquals(emptyList<Long>(), reads)
            owner.lifecycle.currentState = Lifecycle.State.STARTED
            runCurrent()
            advanceTimeBy(500)
            owner.lifecycle.currentState = Lifecycle.State.CREATED
            advanceTimeBy(2000)
            assertEquals(listOf(0L), reads)
            owner.lifecycle.currentState = Lifecycle.State.STARTED
            runCurrent()
            assertEquals(listOf(0L, 2500L), reads)
            assertFalse(rows[1].currentAt(shown.last()))
            advanceTimeBy(1000)
            assertEquals(listOf(0L, 2500L, 3000L), reads)
            assertFalse(rows[0].currentAt(shown.last()))
            owner.lifecycle.currentState = Lifecycle.State.DESTROYED
            job.join()
        } finally {
            Dispatchers.resetMain()
        }
    }

    @Test
    fun noEarlyWakeupForPartialMillisecondsAndNoTimerAfterLeavingThePage() = runTest {
        Dispatchers.setMain(StandardTestDispatcher(testScheduler))
        try {
            val owner = object : LifecycleOwner {
                override val lifecycle = LifecycleRegistry.createUnsafe(this)
            }
            owner.lifecycle.currentState = Lifecycle.State.STARTED
            val shown = mutableListOf<Long>()
            val job = launch {
                owner.lifecycle.followEvidenceTime(listOf(sample(20), sample(80)), {
                    start.plusMillis(currentTime).plusNanos(350_000)
                }) { shown.add(currentTime) }
            }
            advanceTimeBy(21)
            assertEquals(listOf(0L, 20L), shown)
            job.cancelAndJoin()
            advanceTimeBy(100)
            assertEquals(listOf(0L, 20L), shown)
        } finally {
            Dispatchers.resetMain()
        }
    }
}
