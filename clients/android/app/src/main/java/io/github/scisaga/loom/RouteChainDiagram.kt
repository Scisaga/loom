package io.github.scisaga.loom

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.scisaga.loom.route.RoutePathStatus

private data class ChainNode(val label: String, val detail: String, val type: RouteNodeType, val tag: String)
private data class ChainEdge(val label: String, val detail: String, val tag: String)

/** Draws the applied chain using the same state in both orientations. */
@Composable
internal fun RouteChainDiagram(path: RoutePathStatus, allowHorizontal: Boolean = false) {
    val localExit = path.serverChain.isEmpty() && path.finalExit != "direct"
    val nodes = buildList {
        add(ChainNode("本机", if (localExit) "出口 ${path.finalExit}" else "Android", RouteNodeType.PHONE, "route-node-phone"))
        path.serverChain.forEachIndexed { index, name ->
            val role = when {
                path.serverChain.size == 1 -> "入口 · 出口"
                index == 0 -> "入口"
                index == path.serverChain.lastIndex -> "出口"
                else -> "中继"
            }
            add(ChainNode(name, role, RouteNodeType.SERVER, "route-node-server-$index"))
        }
        add(ChainNode("目标地址", "按实际请求访问", RouteNodeType.TARGET, "route-node-target"))
    }
    val edges = buildList {
        path.serverChain.indices.forEach { index ->
            add(ChainEdge(if (index == 0) "当前认证路径" else "继续中继", "不提供逐跳健康结论", "route-edge-$index"))
        }
        val targetLabel = when {
            path.finalExit == "direct" -> "Direct · 本机直连"
            localExit -> "经本机出口"
            else -> "前往目标地址"
        }
        add(ChainEdge(targetLabel, "按实际请求访问", "route-edge-${path.serverChain.size}"))
    }
    if (!allowHorizontal) {
        VerticalRouteChain(nodes, edges)
        return
    }
    BoxWithConstraints(Modifier.fillMaxWidth()) {
        val measurer = rememberTextMeasurer()
        val density = LocalDensity.current
        val baseStyle = LocalTextStyle.current
        val titleStyle = baseStyle.copy(fontSize = 14.sp, lineHeight = 18.sp, fontWeight = FontWeight.Medium)
        val detailStyle = baseStyle.copy(fontSize = 11.sp, lineHeight = 16.sp)
        val edgeStyle = baseStyle.copy(fontSize = 12.sp, lineHeight = 16.sp)
        val nodeWidths = nodes.map { node ->
            val title = measurer.measure(node.label, titleStyle, softWrap = false).size.width
            val detail = measurer.measure(node.detail, detailStyle, softWrap = false).size.width
            with(density) { maxOf(64.dp, maxOf(title, detail).toDp() + 6.dp) }
        }
        val edgeWidth = with(density) {
            edges.maxOf { measurer.measure(it.label, edgeStyle, softWrap = false).size.width }.toDp() + 12.dp
        }
        val minimum = nodeWidths.fold(32.dp) { total, width -> total + width } + (edgeWidth + 16.dp) * edges.size
        if (maxWidth < minimum) {
            VerticalRouteChain(nodes, edges)
        } else {
            val inset = ((maxWidth - minimum) / 5).coerceAtMost(92.dp)
            Row(
                Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(12.dp))
                    .padding(horizontal = 16.dp + inset, vertical = 16.dp)
                    .testTag("route-chain-horizontal"),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                nodes.forEachIndexed { index, node ->
                    Column(Modifier.width(nodeWidths[index]).testTag(node.tag),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Box(Modifier.size(52.dp).background(MaterialTheme.colorScheme.surfaceContainerHighest, RoundedCornerShape(12.dp)),
                            contentAlignment = Alignment.Center) { RouteNodeIcon(node.type) }
                        Text(node.label, color = MaterialTheme.colorScheme.onSurface, style = titleStyle, softWrap = false)
                        Text(node.detail, color = MaterialTheme.colorScheme.onSurfaceVariant, style = detailStyle, softWrap = false)
                    }
                    if (index < edges.size) {
                        val edge = edges[index]
                        Box(Modifier.weight(1f).height(52.dp).testTag(edge.tag)) {
                            Text(edge.label, color = MaterialTheme.colorScheme.onSurfaceVariant, style = edgeStyle, softWrap = false, modifier = Modifier.align(Alignment.TopCenter))
                            val color = MaterialTheme.colorScheme.outline
                            Canvas(Modifier.fillMaxWidth().height(12.dp).align(Alignment.Center)
                                .semantics { contentDescription = "路径方向向右" }) {
                                val center = size.height / 2
                                val arrow = 5.dp.toPx()
                                val stroke = 1.5.dp.toPx()
                                drawLine(color, Offset(0f, center), Offset(size.width, center), stroke, StrokeCap.Round)
                                drawLine(color, Offset(size.width - arrow, center - arrow), Offset(size.width, center), stroke, StrokeCap.Round)
                                drawLine(color, Offset(size.width - arrow, center + arrow), Offset(size.width, center), stroke, StrokeCap.Round)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun VerticalRouteChain(nodes: List<ChainNode>, edges: List<ChainEdge>) {
    Column(Modifier.fillMaxWidth().testTag("route-chain-diagram")) {
        nodes.forEachIndexed { index, node ->
            RouteNode(node.label, node.detail, node.type, node.tag)
            if (index < edges.size) {
                val edge = edges[index]
                RouteEdge(edge.label, edge.detail, edge.tag)
            }
        }
    }
}

internal enum class RouteNodeType { PHONE, SERVER, TARGET }

@Composable
private fun RouteNode(label: String, detail: String, type: RouteNodeType, tag: String) {
    Row(
        Modifier.fillMaxWidth().heightIn(min = 48.dp).testTag(tag),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        RouteNodeIcon(type)
        Column(Modifier.padding(start = 12.dp).weight(1f)) {
            Text(label, color = MaterialTheme.colorScheme.onSurface, fontSize = 14.sp, fontWeight = FontWeight.Medium)
            Text(detail, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp)
        }
    }
}

@Composable
private fun RouteEdge(label: String, detail: String, tag: String) {
    val color = MaterialTheme.colorScheme.outline
    Row(Modifier.fillMaxWidth().height(IntrinsicSize.Min).testTag(tag)) {
        Canvas(
            Modifier
                .width(32.dp)
                .fillMaxHeight()
                .heightIn(min = 60.dp)
                .semantics { contentDescription = "路径方向向下" },
        ) {
            val x = size.width / 2
            val bottom = size.height - 5.dp.toPx()
            drawLine(color, Offset(x, 2.dp.toPx()), Offset(x, bottom), 1.5.dp.toPx(), StrokeCap.Round)
            drawLine(color, Offset(x - 4.dp.toPx(), bottom - 5.dp.toPx()), Offset(x, bottom), 1.5.dp.toPx())
            drawLine(color, Offset(x + 4.dp.toPx(), bottom - 5.dp.toPx()), Offset(x, bottom), 1.5.dp.toPx())
        }
        Column(Modifier.padding(start = 12.dp, top = 6.dp, bottom = 10.dp).weight(1f)) {
            Text(label, color = MaterialTheme.colorScheme.onSurface, fontSize = 13.sp)
            Text(detail, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp)
        }
    }
}

@Composable
internal fun RouteNodeIcon(type: RouteNodeType, modifier: Modifier = Modifier.size(32.dp)) {
    val color = MaterialTheme.colorScheme.onSurface
    Canvas(
        modifier.semantics {
            contentDescription = when (type) {
                RouteNodeType.PHONE -> "本机图标"
                RouteNodeType.SERVER -> "服务器图标"
                RouteNodeType.TARGET -> "目标地址图标"
            }
        },
    ) {
        val unit = size.width / 32f
        val stroke = Stroke(width = 1.5f * unit)
        when (type) {
            RouteNodeType.PHONE -> {
                drawRoundRect(
                    color,
                    Offset(9 * unit, 3 * unit),
                    Size(14 * unit, 26 * unit),
                    CornerRadius(3 * unit),
                    style = stroke,
                )
                drawLine(
                    color,
                    Offset(13 * unit, 24 * unit),
                    Offset(19 * unit, 24 * unit),
                    1.5f * unit,
                    StrokeCap.Round,
                )
            }

            RouteNodeType.SERVER -> listOf(6f, 18f).forEach { y ->
                drawRoundRect(
                    color,
                    Offset(3 * unit, y * unit),
                    Size(26 * unit, 8 * unit),
                    CornerRadius(2 * unit),
                    style = stroke,
                )
                drawCircle(color, unit, Offset(8 * unit, (y + 4) * unit))
                drawLine(color, Offset(15 * unit, (y + 4) * unit), Offset(24 * unit, (y + 4) * unit), unit)
            }

            RouteNodeType.TARGET -> {
                drawCircle(color, 12 * unit, style = stroke)
                drawOval(color, Offset(10 * unit, 4 * unit), Size(12 * unit, 24 * unit), style = stroke)
                drawLine(color, Offset(4 * unit, 16 * unit), Offset(28 * unit, 16 * unit), 1.5f * unit)
            }
        }
    }
}
