package io.github.scisaga.loom.vpn

import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.isActive
import kotlinx.coroutines.yield

private const val INITIAL_RETRY_MILLIS = 5_000L
private const val MAX_RETRY_MILLIS = 30_000L

// A successful request alone does not establish that the currently authorized
// files are complete. Retry only while this same connection still needs them.
internal suspend fun awaitInternetRangeContent(
    current: () -> Boolean,
    available: () -> Boolean,
    fetch: suspend (Long) -> Unit,
): Boolean {
    val context = currentCoroutineContext()
    fun active() = context.isActive && current()
    var round = 0L
    while (active()) {
        if (available()) return active()
        fetch(round++)
        if (!active()) return false
        if (available()) return active()
        delay(INITIAL_RETRY_MILLIS)
    }
    return false
}

/**
 * Each completed underlay binding has its own token. A replacement cancels the
 * previous private call or retry delay. A missing binding waits for the monitor.
 */
internal suspend fun runtimeConfigurationLoop(
    binding: StateFlow<Any?>,
    current: () -> Boolean,
    refresh: suspend (round: Long, nextAfterConfirmation: () -> Long?) -> Boolean,
) {
    var round = 0L
    binding.collectLatest { network ->
        if (network == null) return@collectLatest
        // collectLatest enters its action undispatched. Let the collector resume
        // before a private call blocks on the same service dispatcher.
        yield()
        var retryMillis = INITIAL_RETRY_MILLIS
        val context = currentCoroutineContext()
        fun active() = context.isActive && binding.value === network && current()
        // An empty, authenticated response can start the next round from
        // its own protected readback. No input survives a retry or rebind.
        fun nextAfterConfirmation(): Long? {
            retryMillis = INITIAL_RETRY_MILLIS
            return if (active()) round++ else null
        }
        while (active()) {
            if (refresh(round++, ::nextAfterConfirmation)) {
                retryMillis = INITIAL_RETRY_MILLIS
            } else {
                delay(retryMillis)
                retryMillis = (retryMillis * 2).coerceAtMost(MAX_RETRY_MILLIS)
            }
        }
    }
}
