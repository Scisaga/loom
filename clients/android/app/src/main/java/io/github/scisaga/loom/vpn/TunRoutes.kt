package io.github.scisaga.loom.vpn

import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import kotlinx.coroutines.delay
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import java.net.InetAddress
import java.net.InetSocketAddress

// Derived from the same small host configuration as libbox. No selector
// decision, table or endpoint is retained across a change of Box.
internal data class TunRoute(val pool: String, val source: String)

internal fun mappedTunRoutes(host: JSONObject): List<TunRoute> {
    val pool = host.optJSONObject("dns")?.optJSONObject("fakeip") ?: return emptyList()
    if (!pool.optBoolean("enabled")) return emptyList()
    val inputs = host.getJSONArray("inbounds")
    val tun = (0 until inputs.length()).map(inputs::getJSONObject).single { it.getString("type") == "tun" }
    val addresses = tun.getJSONArray("address")
    val sources = (0 until addresses.length()).map { addresses.getString(it).substringBefore('/') }
    return listOf("inet4_range", "inet6_range").map { key ->
        val network = pool.getString(key).substringBefore('/')
        TunRoute(network, sources.single { (':' in it) == (':' in network) })
    }
}

// UDP connect and getsockname perform a local route lookup for this UID.
// Never write to the socket or protect it from the VPN. Both address families
// must point at the TUN before DNS can hand an app a mapped address.
internal fun TunRoute.installed(): Boolean {
    val family = if (':' in pool) OsConstants.AF_INET6 else OsConstants.AF_INET
    val local = checkNotNull(Os.inet_pton(family, source))
    val target = checkNotNull(Os.inet_pton(family, pool)).address
    target[target.lastIndex] = 1
    val socket = Os.socket(family, OsConstants.SOCK_DGRAM, 0)
    return try {
        Os.connect(socket, InetAddress.getByAddress(target), 443)
        (Os.getsockname(socket) as InetSocketAddress).address == local
    } catch (error: ErrnoException) {
        if (error.errno != OsConstants.ENETUNREACH && error.errno != OsConstants.EHOSTUNREACH) throw error
        false
    } finally {
        Os.close(socket)
    }
}

internal suspend fun awaitTunRoutes(routes: List<TunRoute>, installed: (TunRoute) -> Boolean): Boolean =
    withTimeoutOrNull(1_500L) {
        // Most routes arrive together in the first netd update. A long
        // backoff during that burst also stalls an already queued DNS query.
        var attempts = 0
        while (!routes.all(installed)) {
            val interval = when (++attempts) {
                in 1..8 -> 8L
                9 -> 16L
                10 -> 32L
                else -> 64L
            }
            delay(interval)
        }
        true
    } ?: false
