package io.github.scisaga.loom

import androidx.annotation.DrawableRes
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.scisaga.loom.route.RouteStatus
import io.github.scisaga.loom.route.ServicePolicyStatus

@Composable
internal fun ServicePolicyCard(status: RouteStatus, onRebuild: (String) -> Unit, onSelect: (String, String) -> Unit) {
    Card(
        modifier = Modifier.fillMaxWidth().testTag("service-policy-card"),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(16.dp),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("服务策略", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp, fontWeight = FontWeight.Bold)
            status.services.forEachIndexed { index, service ->
                if (index > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text(service.name, fontWeight = FontWeight.Bold)
                    if (service.policyID.isEmpty()) {
                        Text("请选择策略后使用此服务", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
                    }
                    if (service.options.isNotEmpty()) {
                        ServicePolicyGroup(service, enabled = status.available) { policyID ->
                            onSelect(service.serviceID, policyID)
                        }
                    }
                    val canToggle = (service.scopedInternet || service.nodeService) && service.policyID.isNotEmpty()
                    val canRebuild = status.running && service.enabled && service.policyID.isNotEmpty()
                    val actionsEnabled = status.available && !status.busy
                    if (canToggle || canRebuild) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(24.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            if (canToggle) {
                                ServicePolicyAction(
                                    label = if (service.enabled) "停用此服务" else "启用此服务",
                                    icon = if (service.enabled) R.drawable.ic_service_stop else R.drawable.ic_service_start,
                                    enabled = actionsEnabled,
                                    modifier = Modifier.weight(1f, fill = false).testTag("service-enabled-${service.serviceID}"),
                                    onClick = { onSelect(service.serviceID, if (service.enabled) "" else service.policyID) },
                                )
                            }
                            if (canRebuild) {
                                ServicePolicyAction(
                                    label = "重建该服务连接",
                                    icon = R.drawable.ic_service_rebuild,
                                    enabled = actionsEnabled,
                                    modifier = Modifier.weight(1f, fill = false).testTag("service-rebuild-${service.serviceID}"),
                                    onClick = { onRebuild(service.serviceID) },
                                )
                            }
                        }
                    }
                    if (canRebuild) {
                        Text(
                            "新连接使用当前优选路径，已有连接保持原路径。\n重建会关闭该服务的现有连接。",
                            color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp,
                        )
                    }
                }
            }
            Text(status.detail, color = if (status.blocked) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
        }
    }
}

@Composable
private fun ServicePolicyGroup(service: ServicePolicyStatus, enabled: Boolean, onSelect: (String) -> Unit) {
    val colors = MaterialTheme.colorScheme
    Column(
        Modifier.fillMaxWidth()
            .border(1.dp, MaterialTheme.colorScheme.outline, LoomButtonShape)
            .clip(LoomButtonShape)
            .selectableGroup()
            .testTag("service-policy-group-${service.serviceID}"),
    ) {
        service.options.forEachIndexed { index, policy ->
            if (index > 0) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            val selected = service.enabled && service.policyID == policy.id
            val foreground = if (enabled || selected) colors.onSurface else colors.onSurfaceVariant
            Row(
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
                    .background(if (selected) colors.primaryContainer else colors.surface)
                    .selectable(selected, enabled = enabled, role = Role.RadioButton, onClick = { onSelect(policy.id) })
                    .padding(horizontal = 16.dp, vertical = 8.dp)
                    .testTag("service-policy-${service.serviceID}-${policy.id}"),
                horizontalArrangement = if (service.options.size == 1) Arrangement.Center else Arrangement.Start,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(policy.name, modifier = Modifier.weight(1f), color = foreground,
                    textAlign = if (service.options.size == 1) TextAlign.Center else TextAlign.Start,
                    fontSize = 14.sp, fontWeight = FontWeight.Medium)
                if (selected) {
                    LoomCheckMark(colors.onPrimaryContainer, Modifier.size(16.dp))
                }
            }
        }
    }
}

@Composable
private fun ServicePolicyAction(
    label: String,
    @DrawableRes icon: Int,
    enabled: Boolean,
    modifier: Modifier,
    onClick: () -> Unit,
) {
    TextButton(
        onClick = onClick,
        enabled = enabled,
        modifier = modifier,
        shape = LoomButtonShape,
        colors = ButtonDefaults.textButtonColors(contentColor = MaterialTheme.colorScheme.secondary),
        contentPadding = PaddingValues(0.dp),
    ) {
        Icon(painterResource(icon), contentDescription = null, modifier = Modifier.size(16.dp))
        Spacer(Modifier.width(8.dp))
        Text(label)
    }
}
