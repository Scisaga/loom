package io.github.scisaga.loom.vpn

import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withTimeoutOrNull

/** The existing session report worker has one coalesced pending notification. */
internal suspend fun runtimeReportLoop(
    wakeups: Channel<Unit>, retryMillis: Long, current: () -> Boolean, send: suspend () -> Boolean,
) {
    require(retryMillis > 0)
    while (currentCoroutineContext().isActive && current()) {
        // Capture the latest state once. A change during delivery stays
        // queued even if the preceding snapshot is acknowledged.
        wakeups.tryReceive()
        val acknowledged = send()
        if (!current()) break
        // A successful state report has no refresh deadline. Only retry
        // unconfirmed delivery, always capturing the latest authorized state.
        if (acknowledged) wakeups.receive()
        else withTimeoutOrNull(retryMillis) { wakeups.receive() }
    }
}
