package io.github.scisaga.loom

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import io.github.scisaga.loom.route.RouteBusinessStatus
import kotlinx.coroutines.delay
import java.time.Duration
import java.time.Instant

/** Only the composed observation rows need a clock. The original samples never change. */
@Composable
internal fun rememberEvidenceTime(values: List<RouteBusinessStatus>, running: Boolean): Instant {
    if (!running || values.none { it.current }) return Instant.now()
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    var time by remember(lifecycle, values) { mutableStateOf(Instant.now()) }
    LaunchedEffect(lifecycle, values) {
        lifecycle.followEvidenceTime(values, Instant::now) { time = it }
    }
    return time
}

internal suspend fun Lifecycle.followEvidenceTime(
    values: List<RouteBusinessStatus>,
    clock: () -> Instant,
    display: (Instant) -> Unit,
) {
    val deadlines = values.mapNotNull { row ->
        if (row.current) runCatching { Instant.parse(row.validUntil) }.getOrNull() else null
    }.distinct().sorted()
    if (deadlines.isEmpty()) return
    repeatOnLifecycle(Lifecycle.State.STARTED) {
        while (true) {
            val now = clock()
            display(now)
            val next = deadlines.firstOrNull { it > now } ?: break
            // Round up so a fractional millisecond cannot schedule an early second refresh.
            val wait = Duration.between(now, next)
            delay(wait.toMillis() + if (wait.nano % 1_000_000 == 0) 0 else 1)
        }
    }
}
