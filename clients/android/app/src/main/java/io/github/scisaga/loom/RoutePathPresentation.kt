package io.github.scisaga.loom

import io.github.scisaga.loom.route.RoutePathStatus
import io.github.scisaga.loom.route.RouteStatus
import org.json.JSONObject
import java.time.Instant
import java.util.Locale

internal data class ObservedPathTraffic(
    val service: String,
    val policy: String,
    val exit: String,
    val nodes: List<String>,
    val firstHop: String,
    val download: ULong,
    val upload: ULong,
    val reinjected: ULong,
    val connections: Int,
)

internal data class PathTrafficSnapshot(val at: Instant, val paths: List<ObservedPathTraffic>) {
    fun pathsFor(scope: String, status: RouteStatus): List<ObservedPathTraffic> {
        val exit = status.fixedExits[scope] ?: return emptyList()
        val service = status.services.singleOrNull {
            it.enabled && if (scope == "access") !it.scopedInternet && paths.any { path -> path.service == it.serviceID && path.policy == it.policyID }
            else scope == "internet:${it.serviceID}"
        } ?: return emptyList()
        return paths.filter { it.service == service.serviceID && it.policy == service.policyID && it.exit == exit }
    }
}

internal fun projectPathTraffic(
    value: JSONObject, now: Instant, localNode: String, transportByResource: Map<String, String>,
): PathTrafficSnapshot? {
    val observedAt = value.getLong("observed_at")
    if (observedAt <= 0 || observedAt > now.toEpochMilli() || now.toEpochMilli() - observedAt >= 60_000) return null
    val rows = value.getJSONArray("paths")
    require(rows.length() <= 32)
    val paths = (0 until rows.length()).mapNotNull { index ->
        val row = rows.getJSONObject(index)
        if (row.getString("state") != "active") return@mapNotNull null
        val connections = row.getInt("connections")
        require(connections > 0)
        val values = row.getJSONArray("nodes")
        val nodes = List(values.length(), values::getString)
        val exit = row.getString("final_exit")
        require(nodes.lastOrNull() == exit && nodes.size <= 128)
        val isLocal = nodes.first() == localNode
        val transport = transportByResource[row.optString("first_resource")]
        val label = when {
            isLocal -> "本机转发"
            transport == "wireguard" -> "WG"
            transport == "hysteria2" -> "Hy2"
            else -> return@mapNotNull null
        }
        ObservedPathTraffic(row.getString("service_id"), row.getString("policy_id"), exit,
            if (isLocal && nodes.size > 1) nodes.drop(1) else nodes, label,
            row.getString("download").toULong(), row.getString("upload").toULong(),
            row.getString("reinjected").toULong(), connections)
    }
    return PathTrafficSnapshot(Instant.ofEpochMilli(observedAt), paths)
}

private val byteUnits = listOf("KiB", "MiB", "GiB", "TiB", "PiB", "EiB")

internal fun pathByteCount(bytes: ULong): String {
    if (bytes < 1024uL) return "$bytes B"
    var scaled = bytes.toDouble() / 1024
    var unit = 0
    while (scaled >= 1024 && unit < byteUnits.lastIndex) {
        scaled /= 1024
        unit++
    }
    return "${String.format(Locale.ROOT, "%.1f", scaled).removeSuffix(".0")} ${byteUnits[unit]}"
}

internal data class RoutePathSummary(
    val servicesLabel: String,
    val chainLabel: String,
    val stateLabel: String,
)

/** Groups selectors only when their read-back path and logical exit agree. */
internal fun summarizeRoutePaths(paths: List<RoutePathStatus>): List<RoutePathSummary> = paths
    .groupBy { it.serverChain to it.finalExit }
    .map { (path, groupedPaths) ->
        val services = groupedPaths.map { displayRouteService(it.service) }.distinct()
        val states = groupedPaths.map { displayRouteState(it.state) }.distinct()
        RoutePathSummary(
            servicesLabel = when {
                services.isEmpty() -> "未命名服务"
                services.size <= 2 -> services.joinToString("、")
                else -> "${services.take(2).joinToString("、")} 等 ${services.size} 项"
            },
            chainLabel = displayRouteChain(path.first, path.second),
            stateLabel = "业务结果：${states.joinToString(" / ")}",
        )
    }

internal fun displayRouteChain(serverChain: List<String>, finalExit: String): String = when {
    finalExit == "direct" -> "本机 → 目标地址（Direct）"
    serverChain.isEmpty() -> "本机（出口 $finalExit）→ 目标地址"
    else -> (listOf("本机") + serverChain + "目标地址").joinToString(" → ")
}

internal fun displayRouteService(service: String): String = when {
    service.startsWith("local_network:") -> "局域网 · ${service.removePrefix("local_network:")}"
    service.startsWith("node:") -> "节点服务 · ${service.removePrefix("node:")}"
    service.startsWith("internet:") -> service.removePrefix("internet:")
    service.startsWith("service:") -> service.removePrefix("service:")
    service.startsWith("decl:") -> service.removePrefix("decl:")
    service.startsWith("svc:") -> service.removePrefix("svc:")
    service.startsWith("route:") -> service.removePrefix("route:")
    service.isBlank() -> "未命名服务"
    else -> service
}

internal fun displayRouteCandidate(candidate: String): String = candidate
    .removePrefix("cand:")
    .ifBlank { "Direct" }

internal fun displayRouteState(state: String): String = when (state) {
    "available" -> "可用"
    "unavailable" -> "不可用"
    "unknown" -> "未知"
    else -> "未知"
}
