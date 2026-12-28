package io.github.scisaga.loom

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Text
import androidx.compose.material3.VerticalDivider
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.scisaga.loom.route.RouteStatus
import io.github.scisaga.loom.vpn.ConnectionPhase
import io.github.scisaga.loom.vpn.VpnStatus
import org.json.JSONObject
import java.time.Instant

/** Read-only values from the loaded components and one measurement readback. */
internal data class DiagnosticsUiState(
    val components: String = "正在检查…",
    val measurements: DiagnosticMeasurements? = null,
    val measurementError: String? = null,
    val multipath: List<Pair<String, String>>? = null,
)

internal fun projectDiagnosticMultipath(value: JSONObject): List<Pair<String, String>> {
    val paths = value.optJSONArray("paths") ?: return emptyList()
    return (0 until paths.length()).mapNotNull { index ->
        val path = paths.optJSONObject(index) ?: return@mapNotNull null
        val nodes = path.optJSONArray("nodes") ?: return@mapNotNull null
        val chain = (0 until nodes.length()).map { nodes.getString(it) }.joinToString(" → ")
        val state = when (path.optString("state")) {
            "active" -> "使用中"
            "idle" -> "空闲后释放"
            "no_gain" -> "收益不足"
            "path_failed" -> "线路中断"
            else -> "已关闭"
        }
        val up = path.optString("upload", "0")
        val down = path.optString("download", "0")
        val retry = path.optString("reinjected", "0")
        val count = path.optInt("connections")
        "$chain · ${path.optString("first_resource")}" to "下行 $down B · 上行 $up B · 补发 $retry B · $count 条连接 · $state"
    }
}

internal data class DiagnosticMeasurements(
    val flights: List<Pair<String, Long>>,
    val consumers: List<Pair<String, Long>>,
    val nativeDials: String?,
)

private val flightFields = listOf(
    "started" to "开始",
    "succeeded" to "成功",
    "failed" to "失败",
    "canceled" to "取消",
    "deadline" to "超时",
    "deferred" to "执行推迟",
    "in_flight" to "在途",
)

private val consumerFields = listOf(
    "shared" to "共享",
    "admission_deferred" to "预算推迟",
    "consumer_canceled" to "消费者取消",
    "cache_reused" to "缓存复用检查",
)

internal fun projectDiagnosticMeasurements(usage: JSONObject): DiagnosticMeasurements {
    val host = usage.getJSONObject("host")
    val native = usage.optJSONObject("native")?.getJSONObject("dials")
    val nativeDials = native?.keys()?.asSequence()?.sorted()?.joinToString("\n") { kind ->
        val counts = readDiagnosticCounts(native.getJSONObject(kind), flightFields.filterNot { it.first == "deferred" })
        "$kind  " + counts.joinToString("，") { (label, count) -> "$label $count" }
    }?.takeIf(String::isNotBlank)
    return DiagnosticMeasurements(
        flights = readDiagnosticCounts(host.getJSONObject("flights"), flightFields),
        consumers = readDiagnosticCounts(host, consumerFields),
        nativeDials = nativeDials,
    )
}

private fun readDiagnosticCounts(value: JSONObject, fields: List<Pair<String, String>>): List<Pair<String, Long>> =
    fields.map { (key, label) -> label to value.getLong(key) }

@Composable
internal fun NetworkEvidenceCard(
    status: VpnStatus,
    route: RouteStatus,
    profileName: String,
    deviceName: String,
    diagnostics: DiagnosticsUiState,
    evidenceTime: Instant?,
) {
    val running = route.running && status.phase == ConnectionPhase.CONNECTED
    BoxWithConstraints(Modifier.fillMaxWidth()) {
        val columnGap = 24.dp
        val tabletInset = 24.dp
        val trustWidth = ((maxWidth - tabletInset * 2) * 0.295f).coerceIn(300.dp, 344.dp)
        val tableWidth = 720.dp * LocalDensity.current.fontScale.coerceAtLeast(1f)
        val wide = maxWidth >= tabletInset * 2 + columnGap * 2 + 1.dp + trustWidth + tableWidth
        Card(
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
            shape = RoundedCornerShape(if (wide) 16.dp else 20.dp),
            modifier = Modifier.fillMaxWidth().testTag("network-evidence-card"),
        ) {
            Column(
                Modifier.padding(if (wide) tabletInset else 16.dp),
                verticalArrangement = Arrangement.spacedBy(if (wide) 18.dp else 10.dp),
            ) {
                DiagnosticSummary(profileName, deviceName, status.trustedReport, wide)
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                if (wide) {
                    Row(
                        Modifier.fillMaxWidth().height(IntrinsicSize.Min),
                        horizontalArrangement = Arrangement.spacedBy(columnGap),
                    ) {
                        DiagnosticObservations(route, running, evidenceTime, wide = true, modifier = Modifier.weight(1f))
                        VerticalDivider(Modifier.fillMaxHeight(), color = MaterialTheme.colorScheme.outlineVariant)
                        DiagnosticTrustBoundary(diagnostics, wide = true, modifier = Modifier.width(trustWidth))
                    }
                } else {
                    DiagnosticObservations(route, running, evidenceTime, wide = false, modifier = Modifier.fillMaxWidth())
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    DiagnosticTrustBoundary(diagnostics, wide = false, modifier = Modifier.fillMaxWidth())
                }
            }
        }
    }
}

@Composable
private fun DiagnosticSummary(profileName: String, deviceName: String, report: String, wide: Boolean) {
    if (wide) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(24.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("网络诊断", color = MaterialTheme.colorScheme.onSurface, fontSize = 20.sp, fontWeight = FontWeight.Bold)
            Box(Modifier.weight(1f).padding(start = 40.dp)) {
                DiagnosticProfile(profileName, deviceName, Modifier.widthIn(max = 288.dp))
            }
            DiagnosticReport(report, Modifier.width(184.dp))
        }
    } else {
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text("网络诊断", color = MaterialTheme.colorScheme.onSurface, fontSize = 18.sp, lineHeight = 22.sp, fontWeight = FontWeight.Bold)
            DiagnosticProfile(profileName, deviceName, Modifier.fillMaxWidth())
            DiagnosticReport(report, Modifier.fillMaxWidth())
        }
    }
}

@Composable
private fun DiagnosticProfile(profileName: String, deviceName: String, modifier: Modifier) {
    Row(modifier, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
        DiagnosticDetail("配置", profileName, Modifier.weight(1f))
        if (deviceName.isNotBlank()) DiagnosticDetail("设备", deviceName, Modifier.weight(1f))
    }
}

@Composable
private fun DiagnosticReport(report: String, modifier: Modifier) {
    Row(modifier, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("可信上报", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 13.sp, lineHeight = 18.sp, modifier = Modifier.weight(1f))
        Text(
            report,
            color = MaterialTheme.colorScheme.onSurface,
            fontSize = 13.sp,
            lineHeight = 18.sp,
            fontWeight = FontWeight.Medium,
            textAlign = TextAlign.End,
            modifier = Modifier.weight(1.4f),
        )
    }
}

@Composable
internal fun DiagnosticDetail(label: String, value: String, modifier: Modifier = Modifier, fontSize: TextUnit = 13.sp) {
    Text(
        buildAnnotatedString {
            withStyle(SpanStyle(color = MaterialTheme.colorScheme.onSurfaceVariant)) { append(label) }
            append("  ")
            append(value)
        },
        modifier = modifier,
        color = MaterialTheme.colorScheme.onSurface,
        fontSize = fontSize,
        lineHeight = fontSize * 1.35f,
    )
}

@Composable
private fun DiagnosticObservations(route: RouteStatus, running: Boolean, evidenceTime: Instant?, wide: Boolean, modifier: Modifier) {
    Column(modifier.testTag("diagnostics-observations"), verticalArrangement = Arrangement.spacedBy(if (wide) 16.dp else 10.dp)) {
        BusinessEvidenceRows(route.businessEvidence, running, evidenceTime, wide = wide, diagnostics = true)
        if (wide) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            if (running) {
                Text(route.observationDetail, color = MaterialTheme.colorScheme.onSurface, fontSize = 13.sp, lineHeight = 18.sp,
                    modifier = Modifier.testTag("native-tcp-observation"))
            }
            val separator = if (wide) " " else "\n"
            Text(
                "HTTPS 结果仅适用于对应网址。${separator}本机 TCP 建连观测仅记录连接是否建立。",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 12.sp,
                lineHeight = 18.sp,
            )
        }
    }
}

@Composable
private fun DiagnosticTrustBoundary(diagnostics: DiagnosticsUiState, wide: Boolean, modifier: Modifier) {
    val version = "Loom ${BuildConfig.VERSION_NAME}"
    Column(modifier.testTag("diagnostics-trust-boundary"), verticalArrangement = Arrangement.spacedBy(if (wide) 12.dp else 5.dp)) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
            Text("信任边界", color = MaterialTheme.colorScheme.onSurface, fontSize = 16.sp, lineHeight = if (wide) 24.sp else 20.sp,
                fontWeight = FontWeight.Bold, modifier = Modifier.weight(1f))
            if (!wide) Text(version, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
        }
        Text(diagnostics.components, color = MaterialTheme.colorScheme.onSurface, fontSize = 13.sp, lineHeight = 18.sp, modifier = Modifier.testTag("device-info-card"))
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        Text("本进程测量", color = MaterialTheme.colorScheme.onSurface, fontSize = 13.sp, lineHeight = 18.sp, fontWeight = FontWeight.Bold)
        val measurements = diagnostics.measurements
        if (measurements == null) {
            Text(diagnostics.measurementError ?: "正在检查…", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp, lineHeight = 16.sp)
        } else {
            DiagnosticCountRows(measurements.flights)
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            DiagnosticCountRows(measurements.consumers)
        }
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        val dials = measurements?.nativeDials
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("原生拨号", color = MaterialTheme.colorScheme.onSurface, fontSize = 13.sp, lineHeight = 18.sp)
            Text("独立计数", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp, lineHeight = 18.sp, modifier = Modifier.weight(1f))
            if (dials == null) Text("未知", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 13.sp, lineHeight = 18.sp)
        }
        if (dials != null) Text(dials, color = MaterialTheme.colorScheme.onSurface, fontSize = 12.sp, lineHeight = 18.sp)
        HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        Text("固定出口业务路径", fontSize = 13.sp, fontWeight = FontWeight.Bold)
        val paths = diagnostics.multipath
        if (paths.isNullOrEmpty()) {
            Text(if (paths == null) "未回读" else "当前窗口无业务数据", fontSize = 12.sp)
        } else {
            paths.forEach { (path, counts) ->
                Text(path, fontSize = 13.sp)
                Text(counts, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
            }
        }
        if (wide) Text(version, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
    }
}

@Composable
private fun DiagnosticCountRows(counts: List<Pair<String, Long>>) {
    Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
        counts.chunked(2).forEach { pair ->
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(24.dp)) {
                pair.forEach { (label, count) ->
                    Row(Modifier.weight(1f), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(label, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 13.sp, lineHeight = 17.sp, modifier = Modifier.weight(1.7f))
                        Text(count.toString(), color = MaterialTheme.colorScheme.onSurface, fontSize = 13.sp, lineHeight = 17.sp,
                            modifier = Modifier.weight(1f), textAlign = TextAlign.End)
                    }
                }
                if (pair.size == 1) Spacer(Modifier.weight(1f))
            }
        }
    }
}
