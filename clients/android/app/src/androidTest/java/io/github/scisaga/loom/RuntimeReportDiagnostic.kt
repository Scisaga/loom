package io.github.scisaga.loom

import android.content.Context
import io.github.scisaga.loom.enrollment.ManagedProfile
import io.github.scisaga.loom.enrollment.ManagedProfileStore
import io.github.scisaga.loom.route.AppliedRoute
import io.github.scisaga.loom.route.RouteManager
import io.github.scisaga.loom.route.SelectorClient
import io.github.scisaga.loom.route.hasCompleteReadback
import io.github.scisaga.loom.vpn.LoomVpnService
import io.github.scisaga.loom.vpn.VpnRuntime
import io.github.scisaga.loomcore.Loomcore
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONArray
import org.json.JSONObject

/** Opt-in observer for the existing fixture; no identities or native writes. */
internal suspend fun readRuntimeReportDiagnostic(context: Context, profileId: String): JSONObject {
    val store = ManagedProfileStore(context, profileId)
    val accepted = store.acceptedViewDigest()
    val state = checkNotNull(store.state())
    val routing = RouteManager.get(context)
    fun field(target: Any, name: String): Any? = target.javaClass.getDeclaredField(name).apply {
        isAccessible = true
    }.get(target)
    val lock = field(routing, "operation") as Mutex
    return lock.withLock {
        val profiles = field(routing, "profiles") as Map<*, *>
        val value = checkNotNull(profiles[profileId])
        val running = field(value, "runningProfile") as? ManagedProfile
        val available = field(value, "availableProfile") as? ManagedProfile
        val application = field(value, "application") as? AppliedRoute
        val client = field(value, "selectorClient") as? SelectorClient
        val scopes = JSONArray(running?.serviceScopes ?: "[]")
        val scopeNames = (0 until scopes.length()).map(scopes::getString).toSet()
        val preference = JSONObject(Loomcore.androidPreference(state).decodeToString())
        val service = LoomVpnService::class.java.getDeclaredField("runningService").apply { isAccessible = true }.get(null)
        val active = service?.let { field(it, "activeManagedProfile") as? ManagedProfile }
        val permission = service?.let { field(it, "runtimePermissionCurrent") == true } == true
        val ready = service?.let { field(it, "runtimeResourcesReady") == true } == true
        val choices = preference.getJSONObject("service_policy_ids")
        val enabled = preference.getJSONArray("enabled_internet_service_ids")
        val policiesCurrent = application?.selectors?.all { selected ->
            val service = selected.selector.substringAfter(':', "")
            val active = !selected.selector.startsWith("internet:") ||
                (0 until enabled.length()).any { enabled.getString(it) == service }
            active && choices.has(service) && selected.policyID == choices.getString(service)
        } == true
        @Suppress("UNCHECKED_CAST")
        val readback = application?.hasCompleteReadback(scopeNames,
            field(value, "actual") as Map<String, String>,
            field(value, "actualTargets") as Map<String, Map<String, String>>,
            field(value, "actualPolicies") as Map<String, String>,
            field(value, "actualChoices") as Map<String, io.github.scisaga.loom.route.RouteChoices>) == true
        JSONObject().put("fields_only_observer", true).put("captured_at", java.time.Instant.now().toString())
            .put("accepted_view", accepted).put("active_view", active?.viewDigest.orEmpty())
            .put("native_log_level_in_config", running?.let { JSONObject(it.config).optJSONObject("log")?.optString("level") }.orEmpty())
            .put("permission_current", permission).put("resources_ready", ready)
            .put("VPN_phase", VpnRuntime.status.value.phase.name)
            .put("running_view", running?.viewDigest.orEmpty())
            .put("available_view", available?.viewDigest.orEmpty())
            .put("application_complete_projection", permission && active?.viewDigest == accepted &&
                running?.viewDigest == accepted && client == null && policiesCurrent && readback)
            .put("policies_current", policiesCurrent).put("readback_complete", readback)
            .put("preference", preference)
            .put("scopes", scopes).put("selector_client_present", client != null)
            .put("pending_scopes", JSONArray((0 until scopes.length()).map(scopes::getString).filter { client?.mayWrite(it) == true }))
            .put("application_selectors", JSONArray(application?.execution().orEmpty().map {
                JSONObject().put("scope", it.selector).put("candidate", it.candidate)
                    .put("policy", it.policyID).put("targets", JSONObject(it.targets)).put("choices", JSONObject(it.choices))
            }))
            .put("actual", JSONObject(field(value, "actual") as Map<*, *>))
            .put("actual_targets", JSONObject(field(value, "actualTargets") as Map<*, *>))
            .put("actual_policies", JSONObject(field(value, "actualPolicies") as Map<*, *>))
            .put("actual_choices", JSONObject(field(value, "actualChoices") as Map<*, *>))
            .put("actual_revisions", JSONObject(field(value, "actualRevisions") as Map<*, *>))
    }
}
