package io.github.scisaga.loom

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.scisaga.loom.route.RoutePathStatus
import io.github.scisaga.loom.route.RouteStatus

@Composable
internal fun FixedExitPaths(
    scope: String,
    route: RouteStatus,
    readTraffic: () -> PathTrafficSnapshot?,
    candidate: RoutePathStatus?,
    wide: Boolean,
    onOpenTraffic: () -> Unit,
) {
    val traffic = readTraffic()
    val paths = traffic?.pathsFor(scope, route).orEmpty()
    FixedExitHeader(scope, route.fixedExits.getValue(scope), paths.size, traffic != null,
        onOpenTraffic.takeIf { !wide && paths.isNotEmpty() })
    if (wide && paths.isNotEmpty()) TrafficTableRow(null)
    paths.forEach { path ->
        if (wide) TrafficTableRow(path) else PhonePathRow(path)
    }
    if (wide || paths.isEmpty()) DefaultPath(candidate)
    if (wide && paths.isNotEmpty()) {
        traffic?.let { PathCaption("业务回读  ${it.at}") }
    }
}

@Composable
internal fun PathTrafficPage(scope: String, route: RouteStatus, readTraffic: () -> PathTrafficSnapshot?, onBack: () -> Unit, modifier: Modifier) {
    BackHandler(onBack = onBack)
    val traffic = readTraffic()
    val paths = traffic?.pathsFor(scope, route).orEmpty()
    Column(modifier.verticalScroll(rememberScrollState()).padding(horizontal = 22.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)) {
        TextButton(onClick = onBack, modifier = Modifier.testTag("close-path-traffic")) { Text("‹  当前路径") }
        Text("流量详情", color = MaterialTheme.colorScheme.onSurface, fontSize = 24.sp)
        Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface), shape = RoundedCornerShape(16.dp)) {
            Column(Modifier.fillMaxWidth().padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                FixedExitHeader(scope, route.fixedExits.getValue(scope), paths.size, traffic != null)
                paths.forEach { path ->
                    Column(trafficRow().padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(path.hopLabel(), fontSize = 14.sp, color = MaterialTheme.colorScheme.onSurface)
                            PathCaption("${path.connections} 条连接")
                        }
                        CompactNodeChain(path.nodes)
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            TrafficMetric("有效下行", path.download, Modifier.weight(1f), true)
                            TrafficMetric("有效上行", path.upload, Modifier.weight(1f), true)
                            TrafficMetric("补发字节", path.reinjected, Modifier.weight(1f), false)
                        }
                    }
                }
                val candidate = route.currentPaths.firstOrNull { it.service == scope }
                DefaultPath(candidate)
                candidate?.updatedAt?.takeIf(String::isNotBlank)?.let { PathCaption("选择回读  $it") }
                traffic?.let { PathCaption("业务回读  ${it.at}") }
            }
        }
    }
}

@Composable
private fun FixedExitHeader(scope: String, exit: String, count: Int, observed: Boolean, onOpenTraffic: (() -> Unit)? = null) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(displayRouteService(scope), Modifier.weight(1f), fontSize = 15.sp, color = MaterialTheme.colorScheme.onSurface)
        val label = if (count > 0) "$count 条路径使用中" else if (observed) "暂无活跃业务" else "路径状态未知"
        Text(label, fontSize = 12.sp, color = if (count > 0) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.onSurfaceVariant)
    }
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
        PathCaption("固定出口")
        Text(exit, Modifier.weight(1f), fontSize = 14.sp, color = MaterialTheme.colorScheme.onSurface)
        if (onOpenTraffic != null) {
            TextButton(onClick = onOpenTraffic, modifier = Modifier.testTag("open-path-traffic-$scope")) { Text("流量详情  ›") }
        }
    }
}

private fun ObservedPathTraffic.hopLabel() = when {
    firstHop == "本机转发" -> firstHop
    nodes.size == 1 -> "$firstHop 直达"
    else -> "$firstHop 首跳"
}

@Composable
private fun trafficRow(): Modifier = Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceContainerLow, RoundedCornerShape(8.dp))

@Composable
private fun PhonePathRow(path: ObservedPathTraffic) {
    val direct = path.nodes.size == 1
    Row(trafficRow().heightIn(min = 52.dp).padding(horizontal = 12.dp, vertical = 5.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
        RouteNodeIcon(if (direct) RouteNodeType.PHONE else RouteNodeType.SERVER, Modifier.size(20.dp))
        Column(Modifier.weight(1f)) {
            Text(if (direct) "直达" else "经 ${path.nodes.first()}", color = MaterialTheme.colorScheme.onSurface, fontSize = 14.sp)
            PathCaption(if (path.firstHop == "本机转发") path.firstHop else "${path.firstHop} 首跳")
        }
        Column(Modifier.widthIn(min = 104.dp, max = 128.dp)) {
            listOf("下行" to path.download, "上行" to path.upload).forEach { (label, bytes) ->
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    PathCaption(label)
                    Text(pathByteCount(bytes), Modifier.weight(1f), color = MaterialTheme.colorScheme.secondary,
                        fontSize = 14.sp, textAlign = TextAlign.End)
                }
            }
        }
    }
}

@Composable
private fun TrafficTableRow(path: ObservedPathTraffic?) {
    val base = if (path == null) Modifier.fillMaxWidth() else trafficRow().heightIn(min = 38.dp)
    Row(base.padding(horizontal = 12.dp, vertical = 2.dp), horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalAlignment = Alignment.CenterVertically) {
        PathCaption(path?.hopLabel() ?: "首跳", Modifier.weight(.75f))
        if (path == null) PathCaption("实际路径", Modifier.weight(3.7f))
        else CompactNodeChain(path.nodes, Modifier.weight(3.7f))
        TableValue(path?.let { "${it.connections} 条" } ?: "连接数", Modifier.weight(.7f), path == null)
        TableValue(path?.let { pathByteCount(it.download) } ?: "有效下行", Modifier.weight(.92f), path == null, true)
        TableValue(path?.let { pathByteCount(it.upload) } ?: "有效上行", Modifier.weight(.92f), path == null, true)
        TableValue(path?.let { pathByteCount(it.reinjected) } ?: "补发字节", Modifier.weight(.92f), path == null)
    }
}

@Composable
private fun TableValue(value: String, modifier: Modifier, header: Boolean, accent: Boolean = false) {
    val colors = MaterialTheme.colorScheme
    Text(value, modifier, fontSize = 12.sp, textAlign = TextAlign.End,
        color = if (header) colors.onSurfaceVariant else if (accent) colors.secondary else colors.onSurface)
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun CompactNodeChain(nodes: List<String>, modifier: Modifier = Modifier) {
    FlowRow(modifier, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        (listOf("本机") + nodes).forEachIndexed { index, node ->
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp), verticalAlignment = Alignment.CenterVertically) {
                if (index > 0) PathCaption("›")
                RouteNodeIcon(if (index == 0) RouteNodeType.PHONE else RouteNodeType.SERVER, Modifier.size(20.dp))
                Text(node, color = MaterialTheme.colorScheme.onSurface, fontSize = 13.sp)
            }
        }
    }
}

@Composable
private fun TrafficMetric(label: String, bytes: ULong, modifier: Modifier, accent: Boolean) {
    Column(modifier) {
        PathCaption(label)
        Text(pathByteCount(bytes), fontSize = 14.sp,
            color = if (accent) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.onSurface)
    }
}

@Composable
private fun DefaultPath(candidate: RoutePathStatus?) {
    PathCaption(if (candidate == null) "暂无已选路径" else
        "默认候选  " + candidate.serverChain.ifEmpty { listOf(candidate.finalExit) }.joinToString(" › "))
}

@Composable
private fun PathCaption(text: String, modifier: Modifier = Modifier) {
    Text(text, modifier, fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
}
