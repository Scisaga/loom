package io.github.scisaga.loom.enrollment

import org.json.JSONArray
import java.net.NetworkInterface
import java.util.Collections

/** Ephemeral platform input; unknown must never be treated as an empty underlay. */
internal fun readLocalInterfaceAddresses(): ByteArray = runCatching {
    val addresses = Collections.list(NetworkInterface.getNetworkInterfaces())
        .filter { it.isUp && !it.isLoopback }
        .flatMap { it.interfaceAddresses }
        .filter { !it.address.isLinkLocalAddress }
        .map { "${checkNotNull(it.address.hostAddress).substringBefore('%')}/${it.networkPrefixLength}" }
        .distinct().sorted()
    JSONArray(addresses).toString()
}.getOrDefault("null").encodeToByteArray()
