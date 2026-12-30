package io.github.scisaga.loom.vpn

import io.github.scisaga.loom.enrollment.privateCall
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.currentTime
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test

@OptIn(ExperimentalCoroutinesApi::class)
class RuntimeConfigurationLoopTest {
    @Test
    fun repairedRangeStartsImmediatelyOnlyAfterCurrentFileReadback() = runTest {
        var present = false
        val calls = mutableListOf<Pair<Long, Long>>()
        val ready = awaitInternetRangeContent({ true }, { present }) { round ->
            calls += round to currentTime
            // A completed request with no usable file must still back off.
            if (round == 1L) present = true
        }
        assertEquals(true, ready)
        assertEquals(listOf(0L to 0L, 1L to 5_000L), calls)
        assertEquals(5_000L, currentTime)
        assertEquals(true, awaitInternetRangeContent({ true }, { present }) { error("already repaired") })
    }

    @Test
    fun replacedOrCancelledConnectionCannotStartAfterRangeRepair() = runTest {
        var current = true
        var present = false
        val stale = awaitInternetRangeContent({ current }, { present }) {
            present = true
            current = false
        }
        assertEquals(false, stale)
        var attempts = 0
        val job = launch {
            awaitInternetRangeContent({ true }, { false }) { attempts++ }
            error("cancelled repair returned")
        }
        runCurrent()
        job.cancelAndJoin()
        assertEquals(1, attempts)
        assertEquals(0L, currentTime)
    }

    @Test
    fun changingABindingInterruptsTheBlockingPrivateCallOnTheServiceDispatcher() = runBlocking {
        val binding = MutableStateFlow<Any?>(Any())
        val entered = CountDownLatch(1)
        val release = CountDownLatch(1)
        val job = launch(Dispatchers.IO) {
            runtimeConfigurationLoop(binding, current = { true }) { round, _ ->
                if (round != 0L) awaitCancellation()
                privateCall(
                    run = {
                        entered.countDown()
                        release.await(10, TimeUnit.SECONDS)
                    },
                    cancel = { release.countDown() },
                )
            }
        }
        try {
            check(entered.await(5, TimeUnit.SECONDS))
            binding.value = Any()
            check(release.await(2, TimeUnit.SECONDS)) { "Binding observer blocked behind private I/O" }
        } finally {
            release.countDown()
            job.cancelAndJoin()
        }
    }

    @Test
    fun networkLossCancelsAnActiveWaitAndTheNextBindingResumesImmediately() = runTest {
        val binding = MutableStateFlow<Any?>(null)
        val started = mutableListOf<Long>()
        val cancelled = mutableListOf<Long>()
        val following = backgroundScope.launch {
            runtimeConfigurationLoop(binding, current = { true }) { round, _ ->
                started += round
                try {
                    awaitCancellation()
                } finally {
                    cancelled += round
                }
            }
        }

        advanceTimeBy(60_000)
        assertEquals(emptyList<Long>(), started)
        binding.value = Any()
        runCurrent()
        assertEquals(listOf(0L), started)

        binding.value = null
        runCurrent()
        advanceTimeBy(90_000)
        assertEquals(listOf(0L), started)
        assertEquals(listOf(0L), cancelled)

        binding.value = Any()
        runCurrent()
        assertEquals(listOf(0L, 1L), started)
        following.cancelAndJoin()
        assertEquals(listOf(0L, 1L), cancelled)
    }

    @Test
    fun failureDelayIsBoundedAndAnAuthenticatedSuccessRestoresTheFirstDelay() = runTest {
        val binding = MutableStateFlow<Any?>(Any())
        val starts = mutableListOf<Long>()
        backgroundScope.launch {
            runtimeConfigurationLoop(binding, current = { true }) { round, _ ->
                starts += currentTime
                round == 5L
            }
        }

        advanceTimeBy(95_000)
        runCurrent()
        assertEquals(listOf(0L, 5_000L, 15_000L, 35_000L, 65_000L, 95_000L, 95_000L), starts)

        advanceTimeBy(5_000)
        runCurrent()
        assertEquals(100_000L, starts.last())
    }

    @Test
    fun replacementWhileBackingOffStartsImmediatelyAndResetsTheDelay() = runTest {
        val binding = MutableStateFlow<Any?>(Any())
        val starts = mutableListOf<Long>()
        backgroundScope.launch {
            runtimeConfigurationLoop(binding, current = { true }) { _, _ ->
                starts += currentTime
                false
            }
        }

        advanceTimeBy(16_000)
        assertEquals(listOf(0L, 5_000L, 15_000L), starts)
        binding.value = Any()
        runCurrent()
        assertEquals(16_000L, starts.last())

        advanceTimeBy(5_000)
        runCurrent()
        assertEquals(listOf(0L, 5_000L, 15_000L, 16_000L, 21_000L), starts)
    }

    @Test
    fun continuedWaitResetsRetryAndDoesNotCrossBindingOrSessionChanges() = runTest {
        val binding = MutableStateFlow<Any?>(Any())
        var active = true
        val starts = mutableListOf<Pair<Long, Long>>()
        backgroundScope.launch {
            runtimeConfigurationLoop(binding, current = { active }) { round, next ->
                starts += round to currentTime
                when (round) {
                    0L -> false
                    1L -> {
                        starts += checkNotNull(next()) to currentTime
                        false // The continued wait failed after a confirmation.
                    }
                    3L -> {
                        binding.value = Any()
                        check(next() == null)
                        true
                    }
                    4L -> {
                        active = false
                        check(next() == null)
                        true
                    }
                    else -> error("unexpected round")
                }
            }
        }
        advanceTimeBy(20_000)
        assertEquals(listOf(0L to 0L, 1L to 5_000L, 2L to 5_000L, 3L to 10_000L, 4L to 10_000L), starts)
    }
}
