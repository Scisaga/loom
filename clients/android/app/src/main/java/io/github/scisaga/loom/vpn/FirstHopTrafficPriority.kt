package io.github.scisaga.loom.vpn

internal data class RoutedTraffic(val uploaded: Long, val downloaded: Long) {
    init {
        require(uploaded >= 0 && downloaded >= 0)
    }
}

/** A disposable counter comparison owned by the VPN's existing sampling loop. */
internal class FirstHopTrafficPriority(private val intervalMillis: Long) {
    private var owner: Any? = null
    private var generation = ""
    private var sampledAt: Long? = null
    private var totals: RoutedTraffic? = null
    private var active = true

    fun reset() {
        owner = null
        totals = null
        sampledAt = null
        active = true
    }

    suspend fun prioritize(
        profile: Any,
        networkGeneration: String,
        elapsedMillis: Long,
        read: suspend () -> RoutedTraffic?,
    ): Boolean {
        if (owner !== profile || generation != networkGeneration) {
            reset()
            owner = profile
            generation = networkGeneration
        } else if (sampledAt?.let { elapsedMillis - it < intervalMillis } == true) {
            return active
        }
        val current = read()
        // A reset, first observation or unavailable read is not evidence of quiet traffic.
        active = current == null || current != totals
        totals = current
        sampledAt = elapsedMillis
        return active
    }
}
