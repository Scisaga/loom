package io.github.scisaga.loom

import android.Manifest
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.Image
import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.ColorFilter
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.colorResource
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.repeatOnLifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.scisaga.loom.enrollment.EnrollmentManager
import io.github.scisaga.loom.enrollment.EnrollmentPhase
import io.github.scisaga.loom.enrollment.EnrollmentStatus
import io.github.scisaga.loom.enrollment.readInvitationFile
import io.github.scisaga.libbox.Libbox
import io.github.scisaga.loom.profiles.ConnectionProfile
import io.github.scisaga.loom.profiles.ProfileCatalog
import io.github.scisaga.loom.profiles.checkedProfileName
import io.github.scisaga.loom.route.RouteManager
import io.github.scisaga.loom.route.RouteBusinessStatus
import io.github.scisaga.loom.route.currentAt
import io.github.scisaga.loom.route.RoutePathStatus
import io.github.scisaga.loom.route.RouteStatus
import io.github.scisaga.loom.vpn.ConnectionPhase
import io.github.scisaga.loom.vpn.LoomVpnService
import io.github.scisaga.loom.vpn.VpnConnectionPreference
import io.github.scisaga.loom.vpn.VpnRuntime
import io.github.scisaga.loom.vpn.VpnStatus
import org.json.JSONObject
import io.github.scisaga.loomcore.Loomcore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.time.Instant
import java.time.Duration
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.io.ByteArrayOutputStream
import java.io.InputStream

internal val LoomButtonShape = RoundedCornerShape(12.dp)

internal enum class HomeTab(val label: String) {
    CONNECTION("连接"),
    CONFIGURATION("配置"),
    DIAGNOSTICS("诊断"),
}

class MainActivity : ComponentActivity() {
    private val catalog by lazy { ProfileCatalog.get(this) }
    private val enrollment by lazy { EnrollmentManager.get(this) }
    private var notificationsAllowed by mutableStateOf(true)
    private var pendingConnectProfileId = ""
    private var pendingImportProfileId: String? = null
    private var profileError by mutableStateOf<String?>(null)
    private var selectedTab by mutableStateOf(HomeTab.CONNECTION)

    private val vpnPermission = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) {
        val profileId = pendingConnectProfileId
        pendingConnectProfileId = ""
        if (profileId.isEmpty()) return@registerForActivityResult
        if (it.resultCode == RESULT_OK) {
            if (catalog.contains(profileId)) connect(profileId) else profileError = "原连接配置已不存在"
        } else {
            val detail = "未获得 Android VPN 权限，请在系统确认页允许 Loom 建立 VPN"
            if (VpnRuntime.status.value.activeProfileId.isNotEmpty()) {
                profileError = detail
            } else {
                VpnRuntime.transform { current -> current.copy(
                    phase = ConnectionPhase.ERROR,
                    detail = detail,
                    requestedProfileId = profileId,
                ) }
            }
        }
    }

    private val notificationPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) {
        notificationsAllowed = notificationPermissionGranted()
    }

    private val inviteFile = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        val profileId = pendingImportProfileId ?: return@registerForActivityResult
        pendingImportProfileId = null
        if (uri == null) return@registerForActivityResult
        if (profileId.isNotEmpty() && !catalog.contains(profileId)) {
            profileError = "原导入配置已不存在"
            return@registerForActivityResult
        }
        lifecycleScope.launch {
            try {
                withContext(Dispatchers.IO) {
                    val limit = if (profileId.isEmpty()) MAX_INVITE_BYTES else MAX_IMPORT_BYTES
                    val body = contentResolver.openInputStream(uri)?.use { readBounded(it, limit) }
                        ?: error("无法读取加入文件")
                    require(body.isNotEmpty()) { "配置文件大小无效" }
                    if (profileId.isEmpty()) {
                        try {
                            enrollment.addInvite(readInvitationFile(body))
                        } finally {
                            body.fill(0)
                        }
                    } else {
                        enrollment.importFile(profileId, body)
                    }
                }
                if (profileId.isEmpty()) selectedTab = HomeTab.CONFIGURATION
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                if (profileId.isEmpty()) {
                    profileError = error.message ?: "无法添加配置"
                } else {
                    withContext(Dispatchers.IO) { enrollment.reportImportError(profileId, error) }
                }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        pendingConnectProfileId = savedInstanceState?.getString(STATE_PENDING_CONNECT).orEmpty()
        pendingImportProfileId = savedInstanceState?.getString(STATE_PENDING_IMPORT)
        selectedTab = HomeTab.entries.firstOrNull { it.name == savedInstanceState?.getString(STATE_TAB) } ?: HomeTab.CONNECTION
        notificationsAllowed = notificationPermissionGranted()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
            !notificationsAllowed
        ) {
            notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        catalog.state.value.viewedProfileId.takeIf(String::isNotEmpty)?.let(enrollment::initialize)
        setContent {
            BoxWithConstraints(Modifier.fillMaxSize()) {
                LoomHomeRoute(
                    catalog = catalog,
                    enrollment = enrollment,
                    wideWindow = maxWidth >= 1044.dp,
                    selectedTab = selectedTab,
                    onTabSelected = { selectedTab = it },
                    onConnect = ::requestConnection,
                    onDisconnect = ::disconnect,
                    onAddInvite = ::addScannedProfile,
                    onImportFile = {
                        if (pendingImportProfileId == null) {
                            pendingImportProfileId = it
                            inviteFile.launch(arrayOf("*/*"))
                        }
                    },
                    onDeleteProfile = ::deleteProfile,
                    notificationsAllowed = notificationsAllowed,
                    onOpenNotificationSettings = ::openNotificationSettings,
                    profileError = profileError,
                    onDismissProfileError = { profileError = null },
                )
            }
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putString(STATE_PENDING_CONNECT, pendingConnectProfileId)
        outState.putString(STATE_PENDING_IMPORT, pendingImportProfileId)
        outState.putString(STATE_TAB, selectedTab.name)
        super.onSaveInstanceState(outState)
    }

    override fun onResume() {
        super.onResume()
        notificationsAllowed = notificationPermissionGranted()
        if (VpnRuntime.status.value.phase in setOf(ConnectionPhase.STARTING, ConnectionPhase.CONNECTED)) {
            ContextCompat.startForegroundService(
                this,
                Intent(this, LoomVpnService::class.java).setAction(LoomVpnService.ACTION_SYNC_SYSTEM_POLICY),
            )
        }
    }

    private fun requestConnection(profileId: String) {
        if (!catalog.contains(profileId)) return
        val permission = VpnService.prepare(this)
        if (permission != null) {
            if (pendingConnectProfileId.isNotEmpty()) return
            pendingConnectProfileId = profileId
            vpnPermission.launch(permission)
        } else {
            connect(profileId)
        }
    }

    private fun connect(profileId: String) {
        ContextCompat.startForegroundService(
            this,
            Intent(this, LoomVpnService::class.java)
                .setAction(LoomVpnService.ACTION_CONNECT)
                .putExtra(LoomVpnService.EXTRA_PROFILE_ID, profileId),
        )
    }

    private fun disconnect(profileId: String) {
        val status = VpnRuntime.status.value
        if (profileId != status.requestedProfileId.ifBlank { status.activeProfileId } ||
            status.phase !in setOf(ConnectionPhase.STARTING, ConnectionPhase.CONNECTED)) return
        ContextCompat.startForegroundService(
            this,
            Intent(this, LoomVpnService::class.java)
                .setAction(LoomVpnService.ACTION_DISCONNECT)
                .putExtra(LoomVpnService.EXTRA_PROFILE_ID, profileId),
        )
    }

    private fun addScannedProfile(raw: String) {
        lifecycleScope.launch {
            try {
                enrollment.addInvite(raw)
                selectedTab = HomeTab.CONFIGURATION
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (error: Exception) {
                profileError = error.message ?: "无法添加配置"
            }
        }
    }

    private fun deleteProfile(profileId: String) {
        lifecycleScope.launch(Dispatchers.IO) {
            runCatching {
                val runtime = VpnRuntime.status.value
                check(
                    runtime.phase !in setOf(
                        ConnectionPhase.STARTING,
                        ConnectionPhase.CONNECTED,
                        ConnectionPhase.STOPPING,
                    ) ||
                        profileId !in setOf(runtime.requestedProfileId, runtime.activeProfileId),
                ) { "当前连接配置必须先断开" }
                enrollment.quiesceProfile(profileId)
                val next = runCatching { catalog.removeIndex(profileId) }.getOrElse { error ->
                    enrollment.initialize(profileId)
                    throw error
                }
                val preference = VpnConnectionPreference(this@MainActivity)
                if (preference.profileId() == profileId || next.profiles.isEmpty()) {
                    preference.save(false, next.viewedProfileId)
                }
                VpnRuntime.transform { current ->
                    if (next.profiles.isEmpty() || profileId in setOf(current.requestedProfileId, current.activeProfileId)) {
                        VpnStatus(alwaysOn = current.alwaysOn)
                    } else {
                        current
                    }
                }
                enrollment.removeProfile(profileId)
                RouteManager.get(this@MainActivity).removeProfile(profileId)
                if (next.viewedProfileId.isNotEmpty()) enrollment.initialize(next.viewedProfileId)
            }.onFailure {
                withContext(Dispatchers.Main) {
                    profileError = it.message ?: it.javaClass.simpleName
                }
            }
        }
    }

    private fun notificationPermissionGranted(): Boolean =
        NotificationManagerCompat.from(this).areNotificationsEnabled()

    private fun openNotificationSettings() {
        startActivity(
            Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS)
                .putExtra(Settings.EXTRA_APP_PACKAGE, packageName),
        )
    }

    companion object {
        private const val MAX_INVITE_BYTES = 16 * 1024
        private const val MAX_IMPORT_BYTES = 32 * 1024 * 1024
        private const val STATE_PENDING_CONNECT = "pending-connect-profile-id"
        private const val STATE_PENDING_IMPORT = "pending-import-profile-id"
        private const val STATE_TAB = "home-tab"
    }
}

@Composable
private fun LoomHomeRoute(
    catalog: ProfileCatalog,
    enrollment: EnrollmentManager,
    wideWindow: Boolean,
    selectedTab: HomeTab,
    onTabSelected: (HomeTab) -> Unit,
    onConnect: (String) -> Unit,
    onDisconnect: (String) -> Unit,
    onAddInvite: (String) -> Unit,
    onImportFile: (String) -> Unit,
    onDeleteProfile: (String) -> Unit,
    notificationsAllowed: Boolean,
    onOpenNotificationSettings: () -> Unit,
    profileError: String?,
    onDismissProfileError: () -> Unit,
) {
    val status by VpnRuntime.status.collectAsStateWithLifecycle()
    val profiles by catalog.state.collectAsStateWithLifecycle()
    val viewedProfile = profiles.viewed
    val viewedProfileId = profiles.viewedProfileId
    val enrollmentStatus = remember(viewedProfileId) {
        viewedProfileId.takeIf(String::isNotEmpty)?.let(enrollment::status)
    }
    val join = enrollmentStatus?.collectAsStateWithLifecycle()?.value
        ?: EnrollmentStatus(EnrollmentPhase.NOT_JOINED, "尚无连接配置")
    val context = LocalContext.current
    val preferences = remember(context) { VpnConnectionPreference(context) }
    var keepInbound by remember(preferences) { mutableStateOf(preferences.keepScreenOffInbound()) }
    val routeManager = remember(context) { RouteManager.get(context) }
    val viewedRouteStatus = remember(viewedProfileId) {
        viewedProfileId.takeIf(String::isNotEmpty)?.let(routeManager::status)
    }
    val route = viewedRouteStatus?.let {
        it.updates.collectAsStateWithLifecycle(initialValue = remember(it) { it.value }).value
    } ?: RouteStatus()
    val activeRouteId = status.activeProfileId.takeIf(catalog::contains).orEmpty().ifBlank { viewedProfileId }
    val activeRouteStatus = remember(activeRouteId) {
        activeRouteId.takeIf(String::isNotEmpty)?.let(routeManager::status)
    }
    val activeRoute = if (activeRouteId == viewedProfileId) route else activeRouteStatus?.let {
        it.updates.collectAsStateWithLifecycle(initialValue = remember(it) { it.value }).value
    } ?: RouteStatus()
    val activeEnrollmentStatus = remember(activeRouteId) {
        activeRouteId.takeIf(String::isNotEmpty)?.let(enrollment::status)
    }
    val activeJoin = activeEnrollmentStatus?.collectAsStateWithLifecycle()?.value ?: EnrollmentStatus()
    val diagnosticsOwner = status.activeProfileId.takeIf {
        status.phase == ConnectionPhase.CONNECTED && it == activeRouteId
    }.orEmpty()
    val trafficOwner = diagnosticsOwner.takeIf {
        selectedTab == HomeTab.CONNECTION && activeRoute.running && activeRoute.fixedExits.isNotEmpty()
    }.orEmpty()
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    var pathTraffic by remember(trafficOwner, status.viewDigest, activeRoute.networkGeneration) {
        mutableStateOf<PathTrafficSnapshot?>(null)
    }
    LaunchedEffect(lifecycle, trafficOwner, status.viewDigest, activeRoute.networkGeneration) {
        if (trafficOwner.isEmpty() || activeRoute.networkGeneration.isEmpty()) return@LaunchedEffect
        lifecycle.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            try {
                while (true) {
                    pathTraffic = withContext(Dispatchers.IO) {
                        routeManager.currentPathTraffic(trafficOwner, status.viewDigest, activeRoute.networkGeneration)
                    }
                    delay(5_000)
                }
            } finally {
                pathTraffic = null
            }
        }
    }
    var diagnostics by remember(selectedTab, diagnosticsOwner, status.viewDigest) { mutableStateOf(DiagnosticsUiState()) }
    var scanProfileId by remember { mutableStateOf<String?>(null) }
    var profileSheet by remember { mutableStateOf(false) }
    var renaming by remember { mutableStateOf<ConnectionProfile?>(null) }
    var renameText by remember { mutableStateOf("") }
    var deleting by remember { mutableStateOf<ConnectionProfile?>(null) }
    var connectableProfiles by remember { mutableStateOf(emptySet<String>()) }
    LaunchedEffect(wideWindow, selectedTab, profiles, join.viewDigest, activeJoin.viewDigest, status.activeProfileId) {
        if (wideWindow && selectedTab == HomeTab.CONNECTION) {
            connectableProfiles = withContext(Dispatchers.IO) {
                profiles.profiles.map(ConnectionProfile::id).filter(enrollment::hasCertifiedConfiguration).toSet()
            }
        }
    }
    var evidenceTime by remember { mutableStateOf(Instant.now()) }
    LaunchedEffect(activeRoute.businessEvidence, route.businessEvidence, selectedTab) {
        val rows = activeRoute.businessEvidence + route.businessEvidence
        while (true) {
            val now = Instant.now()
            evidenceTime = now
            val next = rows.filter { it.current }.mapNotNull { runCatching { Instant.parse(it.validUntil) }.getOrNull() }
                .filter { it.isAfter(now) }.minOrNull() ?: break
            delay(Duration.between(now, next).toMillis().coerceAtLeast(1))
        }
    }
    LaunchedEffect(viewedProfileId) {
        if (viewedProfileId.isNotEmpty()) enrollment.initialize(viewedProfileId) else profileSheet = false
    }
    LaunchedEffect(wideWindow, profiles.profiles.size) {
        if (wideWindow || profiles.profiles.size < 2) profileSheet = false
    }
    LaunchedEffect(selectedTab, diagnosticsOwner, status.viewDigest) {
        if (selectedTab != HomeTab.DIAGNOSTICS) return@LaunchedEffect
        diagnostics = withContext(Dispatchers.IO) {
            val versions = runCatching { "libbox ${Libbox.version()} · core ${Loomcore.version()}" }
                .getOrDefault("组件版本未知")
            try {
                val usage = JSONObject(routeManager.measurementUsage(diagnosticsOwner).decodeToString())
                val multipathBody = routeManager.multipathReadback(diagnosticsOwner)
                val multipath = multipathBody.takeIf { it.isNotEmpty() }
                    ?.let { projectDiagnosticMultipath(JSONObject(it.decodeToString())) }
                DiagnosticsUiState(versions, projectDiagnosticMeasurements(usage), multipath = multipath)
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                DiagnosticsUiState(components = versions, measurementError = "无法读取测量统计")
            }
        }
    }
    LoomTheme {
        LoomHomeScreen(
            state = HomeUiState(
                status = status,
                profiles = profiles,
                join = join,
                route = route,
                activeRoute = activeRoute,
                notificationsAllowed = notificationsAllowed,
                diagnostics = diagnostics,
                pathTraffic = { pathTraffic },
                selectedTab = selectedTab,
                evidenceTime = evidenceTime,
                scanning = scanProfileId != null,
                wideWindow = wideWindow,
                connectableProfiles = connectableProfiles,
                keepScreenOffInbound = keepInbound,
                activePermissionRestorationWarning = status.activeProfileId.isNotBlank() && activeJoin.possiblePermissionRestoration,
            ),
            actions = HomeUiActions(
                onTabSelected = {
                    scanProfileId = null
                    onTabSelected(it)
                },
                onScreenOffInbound = {
                    preferences.setKeepScreenOffInbound(it)
                    keepInbound = preferences.keepScreenOffInbound()
                },
                onChooseProfile = { profileSheet = true },
                onConnect = onConnect,
                onDisconnect = onDisconnect,
                onViewProfile = catalog::view,
                onAddProfile = { scanProfileId = "" },
                onRenameProfile = {
                    renameText = it.name
                    renaming = it
                },
                onDeleteProfile = { deleting = it },
                onScanned = {
                    val target = scanProfileId
                    scanProfileId = null
                    if (target == "") onAddInvite(it)
                    else if (target != null && catalog.contains(target)) enrollment.importInvite(target, it)
                },
                onCancelScan = { scanProfileId = null },
                onStartScan = { scanProfileId = viewedProfile?.id },
                onImportFile = onImportFile,
                onRetryEnrollment = enrollment::retry,
                onRefreshEnrollment = enrollment::refreshConfiguration,
                onAbandonEnrollment = enrollment::abandonPending,
                onSelectRoute = { profileID, serviceID, policyID -> routeManager.select(profileID, serviceID, policyID) },
                onRebuildService = routeManager::rebuildServiceConnections,
                onOpenNotificationSettings = onOpenNotificationSettings,
            ),
        )

        if (profileSheet) {
            ProfilePickerSheet(
                index = profiles,
                activeProfileId = status.activeProfileId,
                onSelect = catalog::view,
                onDismiss = { profileSheet = false },
            )
        }
        renaming?.let { profile ->
            ProfileNameDialog(
                title = "重命名配置",
                value = renameText,
                valid = profileNameAvailable(renameText, profiles.profiles, profile.id),
                onValueChange = { renameText = it.take(64) },
                onDismiss = { renaming = null },
                onConfirm = {
                    catalog.rename(profile.id, renameText)
                    if (status.phase in setOf(ConnectionPhase.STARTING, ConnectionPhase.CONNECTED)) {
                        ContextCompat.startForegroundService(
                            context,
                            Intent(context, LoomVpnService::class.java)
                                .setAction(LoomVpnService.ACTION_SYNC_SYSTEM_POLICY),
                        )
                    }
                    renaming = null
                },
            )
        }
        deleting?.let { profile ->
            AlertDialog(
                onDismissRequest = { deleting = null },
                title = { Text("删除“${profile.name}”？") },
                text = { Text("这会删除该配置在本机保存的身份、认证配置和连接偏好，不影响其他配置。") },
                confirmButton = {
                    TextButton(shape = LoomButtonShape, onClick = {
                        deleting = null
                        onDeleteProfile(profile.id)
                    }) { Text("删除") }
                },
                dismissButton = { TextButton(onClick = { deleting = null }, shape = LoomButtonShape) { Text("取消") } },
            )
        }
        profileError?.let { error ->
            AlertDialog(
                onDismissRequest = onDismissProfileError,
                title = { Text("配置操作失败") },
                text = { Text(error) },
                confirmButton = { TextButton(onClick = onDismissProfileError, shape = LoomButtonShape) { Text("确定") } },
            )
        }
    }
}

@Composable
private fun ProfileNameDialog(
    title: String,
    value: String,
    valid: Boolean,
    onValueChange: (String) -> Unit,
    onDismiss: () -> Unit,
    onConfirm: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = {
            OutlinedTextField(
                value = value,
                onValueChange = onValueChange,
                singleLine = true,
                label = { Text("配置名称") },
                modifier = Modifier.testTag("profile-name-input"),
            )
        },
        confirmButton = { TextButton(enabled = valid, onClick = onConfirm, shape = LoomButtonShape) { Text("保存") } },
        dismissButton = { TextButton(onClick = onDismiss, shape = LoomButtonShape) { Text("取消") } },
    )
}

private fun profileNameAvailable(
    value: String,
    profiles: List<ConnectionProfile>,
    renamedProfileId: String = "",
): Boolean {
    val normalized = runCatching { checkedProfileName(value) }.getOrNull() ?: return false
    return profiles.none { it.id != renamedProfileId && it.name == normalized }
}

@Composable
internal fun LoomHeader(profileName: String, status: VpnStatus) {
    Row(
        modifier = Modifier.fillMaxWidth().padding(horizontal = 22.dp, vertical = 14.dp),
        verticalAlignment = Alignment.Top,
    ) {
        Image(
            painter = painterResource(R.drawable.ic_loom),
            contentDescription = "Loom",
            colorFilter = ColorFilter.tint(colorResource(R.color.loom_brand_mark)),
            modifier = Modifier.size(32.dp).testTag("loom-mark"),
        )
        Column(Modifier.padding(start = 9.dp).offset(y = (-4).dp).weight(1f)) {
            Text(
                if (profileName.isEmpty()) "LOOM" else "LOOM · $profileName",
                color = MaterialTheme.colorScheme.onSurface,
                fontSize = 18.sp,
                lineHeight = 20.sp,
                fontWeight = FontWeight.Medium,
                letterSpacing = 2.sp,
                modifier = Modifier.testTag("loom-wordmark"),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                buildString {
                    append("ANDROID · ")
                    append(phaseText(status.phase))
                    if (status.deviceName.isNotBlank()) append(" · ${status.deviceName}")
                },
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 9.sp,
                lineHeight = 12.sp,
                letterSpacing = 1.sp,
            )
        }
    }
}

@Composable
internal fun HomePage(
    title: String,
    subtitle: String,
    scrollState: ScrollState,
    modifier: Modifier = Modifier,
    horizontalPadding: Dp = 22.dp,
    verticalSpacing: Dp = 16.dp,
    content: @Composable ColumnScope.() -> Unit,
) {
    Column(
        modifier = modifier
            .verticalScroll(scrollState)
            .padding(horizontal = horizontalPadding, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(verticalSpacing),
    ) {
        Text(title, color = MaterialTheme.colorScheme.onSurface, fontSize = 26.sp, fontWeight = FontWeight.Bold)
        Text(subtitle, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 13.sp)
        content()
    }
}

@Composable
internal fun HomeTabBar(selected: HomeTab, onSelect: (HomeTab) -> Unit, modifier: Modifier = Modifier) {
    NavigationBar(
        containerColor = MaterialTheme.colorScheme.surface,
        tonalElevation = 0.dp,
        modifier = modifier.testTag("home-tabs"),
    ) {
        HomeTab.entries.forEach { tab ->
            NavigationBarItem(
                selected = selected == tab,
                onClick = { onSelect(tab) },
                icon = { HomeTabIcon(tab, selected == tab) },
                label = { Text(tab.label) },
                modifier = Modifier.testTag("tab-${tab.name.lowercase()}"),
                colors = NavigationBarItemDefaults.colors(
                    selectedIconColor = MaterialTheme.colorScheme.onPrimaryContainer,
                    selectedTextColor = MaterialTheme.colorScheme.secondary,
                    indicatorColor = MaterialTheme.colorScheme.primaryContainer,
                    unselectedIconColor = MaterialTheme.colorScheme.onSurfaceVariant,
                    unselectedTextColor = MaterialTheme.colorScheme.onSurfaceVariant,
                ),
            )
        }
    }
}

@Composable
private fun HomeTabIcon(tab: HomeTab, selected: Boolean) {
    val color = if (selected) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onSurfaceVariant
    Canvas(Modifier.size(22.dp)) {
        val width = 1.8.dp.toPx()
        val line = Stroke(width = width, cap = StrokeCap.Round, join = StrokeJoin.Round)
        when (tab) {
            HomeTab.CONNECTION -> {
                drawCircle(color = color, radius = size.minDimension * 0.33f, style = line)
                drawLine(
                    color = color,
                    start = Offset(size.width * 0.5f, size.height * 0.08f),
                    end = Offset(size.width * 0.5f, size.height * 0.46f),
                    strokeWidth = width,
                    cap = StrokeCap.Round,
                )
            }

            HomeTab.CONFIGURATION -> {
                listOf(0.25f to 0.35f, 0.5f to 0.68f, 0.75f to 0.45f).forEach { (y, knob) ->
                    drawLine(
                        color = color,
                        start = Offset(size.width * 0.16f, size.height * y),
                        end = Offset(size.width * 0.84f, size.height * y),
                        strokeWidth = width,
                        cap = StrokeCap.Round,
                    )
                    drawCircle(
                        color = color,
                        radius = size.minDimension * 0.09f,
                        center = Offset(size.width * knob, size.height * y),
                    )
                }
            }

            HomeTab.DIAGNOSTICS -> {
                val path = Path().apply {
                    moveTo(size.width * 0.08f, size.height * 0.5f)
                    lineTo(size.width * 0.3f, size.height * 0.5f)
                    lineTo(size.width * 0.43f, size.height * 0.16f)
                    lineTo(size.width * 0.6f, size.height * 0.84f)
                    lineTo(size.width * 0.74f, size.height * 0.5f)
                    lineTo(size.width * 0.92f, size.height * 0.5f)
                }
                drawPath(path = path, color = color, style = line)
            }
        }
    }
}

internal fun enrollmentSummary(join: EnrollmentStatus): String = when {
    join.phase == EnrollmentPhase.READY -> "设备已加入 · 认证配置已保存"
    join.phase == EnrollmentPhase.PULLING -> "正在下载并验证配置更新"
    join.phase == EnrollmentPhase.ERROR && join.viewDigest.isNotEmpty() -> "已加入 · 认证配置保留，需要处理"
    join.viewDigest.isNotEmpty() -> "设备已加入 · 已安装配置保留"
    else -> "加入网络、管理配置与本机信息"
}

@Composable
internal fun ConnectionCard(
    status: VpnStatus,
    viewedProfile: ConnectionProfile,
    activeProfile: ConnectionProfile?,
    requestedProfile: ConnectionProfile?,
    hasManagedProfile: Boolean,
    canChoose: Boolean,
    onChoose: () -> Unit,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
) {
    val connected = status.phase == ConnectionPhase.CONNECTED && activeProfile != null
    val pending = requestedProfile != null &&
        (status.phase == ConnectionPhase.STARTING || connected && requestedProfile != activeProfile)
    val cancelling = pending && requestedProfile == viewedProfile
    val disconnecting = connected && !pending && activeProfile == viewedProfile
    val colors = MaterialTheme.colorScheme
    val runtimeName = when (status.phase) {
        ConnectionPhase.CONNECTED -> activeProfile?.name
        ConnectionPhase.STARTING, ConnectionPhase.STOPPING, ConnectionPhase.ERROR -> requestedProfile?.name ?: activeProfile?.name
        else -> null
    }
    Card(
        colors = CardDefaults.cardColors(containerColor = colors.surface),
        shape = RoundedCornerShape(20.dp),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            if (canChoose) {
                OutlinedButton(
                    onClick = onChoose,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 60.dp).testTag("choose-profile"),
                    shape = LoomButtonShape,
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = if (connected && activeProfile != viewedProfile) colors.primaryContainer else colors.surface,
                    ),
                    border = BorderStroke(1.dp, colors.outline),
                    contentPadding = PaddingValues(horizontal = 16.dp, vertical = 6.dp),
                ) {
                    Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text("连接配置", color = colors.onSurfaceVariant, fontSize = 12.sp)
                            Text(viewedProfile.name, color = colors.onSurface, fontSize = 17.sp, fontWeight = FontWeight.Bold,
                                modifier = Modifier.testTag("connection-profile-name"))
                        }
                        Text("选择", color = colors.secondary, fontSize = 14.sp, modifier = Modifier.padding(start = 8.dp, end = 8.dp))
                        Canvas(Modifier.size(12.dp)) {
                            val stroke = 1.8.dp.toPx()
                            drawLine(colors.secondary, Offset(0f, size.height * .35f), Offset(size.width / 2, size.height * .7f), stroke, StrokeCap.Round)
                            drawLine(colors.secondary, Offset(size.width / 2, size.height * .7f), Offset(size.width, size.height * .35f), stroke, StrokeCap.Round)
                        }
                    }
                }
            }
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                if (connected) {
                    LoomCheckMark(colors.onSurface, Modifier.size(10.dp))
                } else {
                    val indicator = when (status.phase) {
                        ConnectionPhase.ERROR -> colors.error
                        ConnectionPhase.STARTING, ConnectionPhase.STOPPING -> colors.tertiary
                        else -> colors.onSurfaceVariant
                    }
                    Box(Modifier.size(10.dp).background(indicator, CircleShape))
                }
                val label = if (status.phase == ConnectionPhase.DISCONNECTED && !hasManagedProfile) "尚未加入网络" else phaseText(status.phase)
                Text(
                    listOfNotNull(label, runtimeName ?: viewedProfile.name.takeIf { !canChoose }).joinToString(" · "),
                    modifier = Modifier.padding(start = 6.dp).weight(1f).testTag("connection-status"),
                    color = MaterialTheme.colorScheme.onSurface,
                    fontWeight = FontWeight.Bold,
                    fontSize = 20.sp,
                )
            }
            if (pending && connected) {
                Text("正在切换到 ${requestedProfile?.name.orEmpty()}", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 13.sp)
            } else if (status.detail.isNotBlank() && status.detail != phaseText(status.phase) &&
                status.phase != ConnectionPhase.DISCONNECTED) {
                Text(
                    status.detail,
                    color = if (status.phase == ConnectionPhase.ERROR) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 12.sp,
                )
            }
            if (status.alwaysOn) {
                Text(
                    "Android 已开启“始终开启 VPN”，断开请在系统 VPN 设置中管理。",
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    fontSize = 12.sp,
                    modifier = Modifier.testTag("always-on-guidance"),
                )
            }
            val actionModifier = Modifier.fillMaxWidth().heightIn(min = 50.dp).testTag("connection-toggle")
            if (cancelling || disconnecting) {
                OutlinedButton(
                    onClick = onDisconnect,
                    enabled = !status.alwaysOn,
                    modifier = actionModifier,
                    shape = LoomButtonShape,
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = colors.onSurface),
                    border = BorderStroke(1.dp, if (status.alwaysOn) colors.outlineVariant else colors.outline),
                ) {
                    Text(when {
                        status.alwaysOn -> "由系统保持连接"
                        cancelling -> "取消连接"
                        else -> "断开"
                    })
                }
            } else {
                Button(
                    onClick = onConnect,
                    enabled = status.phase != ConnectionPhase.STOPPING && !pending && hasManagedProfile,
                    modifier = actionModifier,
                    shape = LoomButtonShape,
                ) {
                    Text(when {
                        pending -> "正在连接"
                        connected && hasManagedProfile -> "切换到 ${viewedProfile.name}"
                        hasManagedProfile -> "连接 ${viewedProfile.name}"
                        else -> "请先加入网络"
                    })
                }
            }
        }
    }
}

@Composable
internal fun JoinedDeviceCard(
    profile: ConnectionProfile,
    status: EnrollmentStatus,
    onRefresh: () -> Unit,
    onImportFile: () -> Unit,
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth().testTag("enrollment-card"),
    ) {
        Column(Modifier.padding(horizontal = 16.dp, vertical = 14.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Text("连接配置", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp, fontWeight = FontWeight.Bold)
                    Text(
                        profile.name,
                        color = MaterialTheme.colorScheme.onSurface,
                        fontSize = 17.sp,
                        fontWeight = FontWeight.Bold,
                        modifier = Modifier.testTag("profile-name"),
                    )
                    Text(
                        buildString {
                            if (status.deviceName.isNotBlank()) append("设备 ${status.deviceName} · ")
                            append("认证配置已保存")
                        },
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontSize = 12.sp,
                    )
                }
                TextButton(onClick = onRefresh, modifier = Modifier.testTag("refresh-config"), shape = LoomButtonShape) {
                    Text("检查更新")
                }
            }
            OutlinedButton(
                onClick = onImportFile,
                modifier = Modifier.fillMaxWidth().testTag("import-certified-config"),
                shape = LoomButtonShape,
            ) {
                Text("导入签名配置")
            }
        }
    }
}

@Composable
internal fun CurrentPathCard(
    route: RouteStatus,
    running: Boolean,
    profileId: String,
    profileName: String,
    evidenceTime: Instant = Instant.EPOCH,
    pathTraffic: () -> PathTrafficSnapshot? = { null },
    onOpenTraffic: (String) -> Unit = {},
    modifier: Modifier = Modifier,
) {
    var showingDetails by rememberSaveable(profileId) { mutableStateOf(true) }
    val paths = if (running) route.currentPaths.associateBy(RoutePathStatus::service) else emptyMap()
    val serviceScopes = if (running) {
        (paths.keys + route.scopesWithoutPath).sortedWith(compareBy<String>({ it.substringAfter(':') }, { it }))
    } else {
        emptyList()
    }
    val showEvidence = running || route.businessEvidence.isNotEmpty()
    val hasFixedPaths = running && route.fixedExits.isNotEmpty()
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(16.dp),
        modifier = modifier.fillMaxWidth().testTag("route-summary-card"),
    ) {
        BoxWithConstraints {
            val wide = maxWidth >= 720.dp
            val inset = Modifier.padding(horizontal = if (wide) 24.dp else 16.dp)
            val divider = if (wide) Modifier else inset
            Column(Modifier.padding(vertical = 16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(Modifier.fillMaxWidth().then(inset), verticalAlignment = Alignment.CenterVertically) {
                    Row(Modifier.weight(1f), verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        Text("当前路径", color = MaterialTheme.colorScheme.onSurface, fontSize = if (wide) 20.sp else 17.sp)
                        if (wide && running && profileName.isNotBlank()) {
                            Text(profileName, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp, modifier = Modifier.testTag("path-profile-name"))
                        }
                    }
                    Surface(color = MaterialTheme.colorScheme.surfaceContainerHighest, shape = RoundedCornerShape(20.dp)) {
                        Text(if (running) "当前连接" else "未连接", color = if (running) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.onSurfaceVariant,
                            fontSize = 11.sp,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp))
                    }
                }
                if (!wide && running && profileName.isNotBlank()) {
                    Text(profileName, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp, modifier = inset.testTag("path-profile-name"))
                }
                if (wide || hasFixedPaths) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                } else if (showEvidence) {
                    BusinessEvidenceRows(route.businessEvidence, running, evidenceTime, modifier = inset)
                }
                when {
                    serviceScopes.isEmpty() -> Text(
                        if (running) "当前没有已选业务路径" else "连接后显示各服务的实际路径",
                        color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 13.sp, modifier = inset,
                    )
                    showingDetails -> {
                        if (!wide && !hasFixedPaths) HorizontalDivider(divider, color = MaterialTheme.colorScheme.outlineVariant)
                        Column(Modifier.fillMaxWidth().testTag("route-details-inline"),
                            verticalArrangement = Arrangement.spacedBy(12.dp)) {
                            if (!hasFixedPaths) Text("路径详情", color = MaterialTheme.colorScheme.onSurface,
                                fontSize = if (wide) 16.sp else 14.sp, modifier = inset)
                            serviceScopes.forEachIndexed { index, scope ->
                                key(scope) {
                                    if (index > 0) HorizontalDivider(divider, color = MaterialTheme.colorScheme.outlineVariant)
                                    Column(Modifier.fillMaxWidth().then(inset).testTag("route-detail-$scope"),
                                        verticalArrangement = Arrangement.spacedBy(if (scope in route.fixedExits && wide) 6.dp else 8.dp)) {
                                        val path = paths[scope]
                                        if (scope in route.fixedExits) {
                                            FixedExitPaths(scope, route, pathTraffic, path, wide) { onOpenTraffic(scope) }
                                        } else {
                                            Text(displayRouteService(scope), color = MaterialTheme.colorScheme.onSurface, fontSize = if (wide) 14.sp else 15.sp)
                                            if (path == null) {
                                                Text("该服务当前没有已选路径", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 13.sp)
                                            } else {
                                                RouteDetail(path, wide)
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    else -> Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        val summaries = summarizeRoutePaths(serviceScopes.mapNotNull(paths::get))
                        if (summaries.isEmpty()) Text("当前没有已选业务路径", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 13.sp, modifier = inset)
                        summaries.take(2).forEachIndexed { index, summary ->
                            if (index > 0) HorizontalDivider(divider, color = MaterialTheme.colorScheme.outlineVariant)
                            Column(inset, verticalArrangement = Arrangement.spacedBy(3.dp)) {
                                Text(summary.servicesLabel, color = MaterialTheme.colorScheme.onSurface, fontWeight = FontWeight.Bold)
                                Text(summary.chainLabel, color = MaterialTheme.colorScheme.onSurface, fontSize = 13.sp)
                                Text(summary.stateLabel, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
                            }
                        }
                        if (summaries.size > 2) {
                            Text("另有 ${summaries.size - 2} 组实际路径", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp, modifier = inset)
                        }
                        OutlinedButton(
                            onClick = { showingDetails = true },
                            modifier = inset.fillMaxWidth().testTag("route-details-open"),
                            shape = LoomButtonShape,
                        ) { Text("查看 ${serviceScopes.size} 项详情") }
                    }
                }
                if ((wide || hasFixedPaths) && showEvidence) {
                    HorizontalDivider(divider, color = MaterialTheme.colorScheme.outlineVariant)
                    BusinessEvidenceRows(route.businessEvidence, running, evidenceTime, wide = wide, modifier = inset)
                }
                if (showingDetails && serviceScopes.isNotEmpty()) {
                    if (wide) HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                    Row(Modifier.fillMaxWidth().then(inset), horizontalArrangement = if (wide) Arrangement.End else Arrangement.Center) {
                        if (wide) {
                            OutlinedButton(
                                onClick = { showingDetails = false },
                                modifier = Modifier.widthIn(min = 112.dp).testTag("route-details-close"),
                                shape = LoomButtonShape,
                            ) { Text("收起") }
                        } else {
                            TextButton(
                                onClick = { showingDetails = false },
                                modifier = Modifier.testTag("route-details-close"),
                                shape = LoomButtonShape,
                            ) { Text("收起") }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun RouteDetail(path: RoutePathStatus, wide: Boolean) {
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        RouteChainDiagram(path, allowHorizontal = wide)
        val result = displayRouteState(path.state)
        val candidate = "实际候选：${displayRouteCandidate(path.candidate)}"
        val readback = path.updatedAt.takeIf(String::isNotBlank)?.let { "路径确认：$it" }
        if (wide) {
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(16.dp),
                verticalAlignment = Alignment.CenterVertically) {
                Row(Modifier.weight(1.35f), horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically) {
                    Text("候选结果", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
                    if (path.state == "available") AvailableBadge(result) else Text(result, color = MaterialTheme.colorScheme.onSurface, fontSize = 12.sp)
                }
                Text(candidate, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp, modifier = Modifier.weight(2f))
                if (readback != null) Text(readback, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp, modifier = Modifier.weight(2f))
            }
        } else {
            Text("候选结果：$result", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
            Text(candidate, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
            if (readback != null) Text(readback, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp)
        }
    }
}

@Composable
internal fun BusinessEvidenceRows(
    values: List<RouteBusinessStatus>,
    running: Boolean,
    now: Instant,
    wide: Boolean = false,
    diagnostics: Boolean = false,
    modifier: Modifier = Modifier,
) {
    val grouped = wide || diagnostics
    Column(modifier.fillMaxWidth().testTag("business-evidence"), verticalArrangement = Arrangement.spacedBy(if (grouped) 8.dp else 10.dp)) {
        Text("业务观测", color = MaterialTheme.colorScheme.onSurface, fontSize = if (grouped) 16.sp else 14.sp,
            lineHeight = if (diagnostics) 20.sp else TextUnit.Unspecified, fontWeight = FontWeight.Bold)
        when {
            values.isEmpty() -> Text("未知 · 没有当前授权目标的对应样本", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
            wide -> BusinessEvidenceTable(values, running, now, diagnostics)
            diagnostics -> values.forEach { value -> DiagnosticBusinessObservation(value, running, now) }
            else -> values.forEach { value ->
                Column(Modifier.fillMaxWidth().testTag("business-target-${value.scope}-${value.target}"),
                    verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Text(displayRouteService(value.scope), color = MaterialTheme.colorScheme.onSurface, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                    Text(value.target, color = MaterialTheme.colorScheme.onSurface, fontSize = 12.sp)
                    Text(businessObservationText(value, running, now), color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp)
                    if (value.candidate.isNotBlank()) Text("来源候选：${displayRouteCandidate(value.candidate)}", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp)
                    if (value.observedAt.isNotBlank()) {
                        Text("采样：${value.observedAt}", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp)
                        Text("有效至：${value.validUntil}", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp)
                        value.metricMillis?.let { Text("业务探测耗时：$it ms", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 11.sp) }
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun DiagnosticBusinessObservation(value: RouteBusinessStatus, running: Boolean, now: Instant) {
    val label = businessObservationText(value, running, now, compact = true)
    val missing = value.observedAt.isBlank()
    Column(
        Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(8.dp)).padding(horizontal = 12.dp, vertical = 8.dp)
            .testTag("business-target-${value.scope}-${value.target}"),
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        Row(
            Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Text(displayRouteService(value.scope), color = MaterialTheme.colorScheme.onSurface, fontSize = 14.sp, lineHeight = 18.sp,
                fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
            if (running && value.currentAt(now) && value.result == "available") {
                AvailableBadge(label)
            } else {
                Text(label, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp, lineHeight = 16.sp, textAlign = TextAlign.End,
                    modifier = Modifier.weight(1f))
            }
        }
        Text(value.target, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp, lineHeight = 16.sp)
        FlowRow(
            Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            if (value.candidate.isNotBlank()) {
                DiagnosticDetail("来源候选", displayRouteCandidate(value.candidate), Modifier.padding(end = 8.dp), fontSize = 12.sp)
            }
            if (missing) {
                Text("尚无对应观测", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp, lineHeight = 16.sp)
            } else {
                value.metricMillis?.let { DiagnosticDetail("探测耗时", "$it ms", fontSize = 12.sp) }
            }
        }
        if (!missing) {
            Text(formatObservationTimes(value), color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp, lineHeight = 18.sp)
        }
    }
}

private fun businessObservationText(value: RouteBusinessStatus, running: Boolean, now: Instant, compact: Boolean = false): String {
    val result = displayRouteState(value.result)
    return when {
        value.observedAt.isBlank() -> if (compact) "未知" else "未知 · 尚无对应观测"
        running && value.currentAt(now) -> if (compact) "当前$result" else "当前目标观测：$result"
        else -> if (compact) "历史$result · 当前未知" else "历史目标观测：$result · 当前结果未知"
    }
}

@Composable
private fun BusinessEvidenceTable(values: List<RouteBusinessStatus>, running: Boolean, now: Instant, diagnostics: Boolean) {
    val weights = if (diagnostics) listOf(1.85f, 1.3f, 1.2f, 0.9f, 1.85f) else listOf(2.2f, 1.45f, 1.45f, 1f, 2.9f)
    val horizontalPadding = if (diagnostics) 16.dp else 12.dp
    Row(Modifier.fillMaxWidth().padding(horizontal = horizontalPadding), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        listOf("服务与目标", "观测结果", "来源候选", "探测耗时", "采样与有效期").forEachIndexed { index, label ->
            Text(label, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp, lineHeight = 16.sp, modifier = Modifier.weight(weights[index]))
        }
    }
    values.forEach { value ->
        Row(
            Modifier.fillMaxWidth().heightIn(min = if (diagnostics) 64.dp else 0.dp)
                .background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(8.dp)).padding(horizontal = horizontalPadding, vertical = if (diagnostics) 12.dp else 8.dp)
                .testTag("business-target-${value.scope}-${value.target}"),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            Column(Modifier.weight(weights[0])) {
                Text(displayRouteService(value.scope), color = MaterialTheme.colorScheme.onSurface, fontSize = 14.sp, lineHeight = 18.sp, fontWeight = FontWeight.SemiBold)
                Text(value.target, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp, lineHeight = 16.sp)
            }
            val current = running && value.currentAt(now)
            Column(Modifier.weight(weights[1])) {
                val label = businessObservationText(value, running, now, compact = true)
                if (current && value.result == "available") AvailableBadge(label)
                else Text(label, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp, lineHeight = 16.sp)
                if (diagnostics && value.observedAt.isBlank()) {
                    Text("尚无对应观测", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp, lineHeight = 16.sp)
                }
            }
            Text(value.candidate.takeIf(String::isNotBlank)?.let(::displayRouteCandidate) ?: "—",
                color = MaterialTheme.colorScheme.onSurface, fontSize = 12.sp, lineHeight = 16.sp, modifier = Modifier.weight(weights[2]))
            Text(value.metricMillis?.let { "$it ms" } ?: "—", color = MaterialTheme.colorScheme.onSurface, fontSize = 12.sp, lineHeight = 16.sp,
                modifier = Modifier.weight(weights[3]))
            Text(formatObservationTimes(value), color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp, lineHeight = 16.sp,
                modifier = Modifier.weight(weights[4]))
        }
    }
}

@Composable
private fun AvailableBadge(label: String) {
    Surface(color = MaterialTheme.colorScheme.surfaceContainerHighest, shape = RoundedCornerShape(20.dp)) {
        Text(label, color = MaterialTheme.colorScheme.onSurface, fontSize = 12.sp, lineHeight = 16.sp, fontWeight = FontWeight.SemiBold,
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 4.dp))
    }
}

private fun formatObservationTimes(value: RouteBusinessStatus): String {
    if (value.observedAt.isBlank()) return "—"
    val sampled = runCatching { Instant.parse(value.observedAt).atOffset(ZoneOffset.UTC) }.getOrNull()
    val expiry = runCatching { Instant.parse(value.validUntil).atOffset(ZoneOffset.UTC) }.getOrNull()
    return if (sampled != null && expiry != null && sampled.toLocalDate() == expiry.toLocalDate()) {
        val time = DateTimeFormatter.ISO_LOCAL_TIME
        "${sampled.toLocalDate()} UTC\n采样 ${time.format(sampled)}  有效至 ${time.format(expiry)}"
    } else {
        "采样 ${value.observedAt}\n有效至 ${value.validUntil}"
    }
}

@Composable
internal fun NotificationPermissionCard(onOpenSettings: () -> Unit) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.tertiaryContainer),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth().testTag("notification-permission-card"),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("连接通知已关闭", color = MaterialTheme.colorScheme.onSurface, fontSize = 17.sp, fontWeight = FontWeight.Bold)
            Text(
                "VPN 可以继续运行，但连接状态和故障提醒可能不可见。请在系统设置中允许 Loom 通知。",
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontSize = 13.sp,
            )
            OutlinedButton(
                onClick = onOpenSettings,
                modifier = Modifier.fillMaxWidth().testTag("open-notification-settings"),
                shape = LoomButtonShape,
            ) {
                Text("打开通知设置")
            }
        }
    }
}

@Composable
internal fun EnrollmentCard(
    profile: ConnectionProfile,
    status: EnrollmentStatus,
    onScan: () -> Unit,
    onImportFile: () -> Unit,
    onRetry: () -> Unit,
    onRefresh: () -> Unit,
    onAbandonPending: () -> Unit,
) {
    var confirmAbandon by remember(status.canAbandonPending) { mutableStateOf(false) }
    if (confirmAbandon) {
        AlertDialog(
            onDismissRequest = { confirmAbandon = false },
            title = { Text("放弃本机待加入事务？") },
            text = {
                Text("这会删除手机保存的一次性加入凭据，但不会删除 Keystore 设备密钥，也不会撤销或修复中控中的 Device。")
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        confirmAbandon = false
                        onAbandonPending()
                    },
                    shape = LoomButtonShape,
                ) { Text("确认放弃") }
            },
            dismissButton = {
                TextButton(onClick = { confirmAbandon = false }, shape = LoomButtonShape) { Text("继续保留") }
            },
        )
    }
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth().testTag("enrollment-card"),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("加入网络", color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 12.sp, fontWeight = FontWeight.Bold)
            Text(
                "${profile.name} · ${if (status.phase == EnrollmentPhase.ERROR && status.viewDigest.isNotEmpty()) "已加入，需要处理" else enrollmentTitle(status.phase)}",
                color = MaterialTheme.colorScheme.onSurface,
                fontSize = 17.sp,
                fontWeight = FontWeight.Bold,
            )
            Text(status.detail, color = MaterialTheme.colorScheme.onSurfaceVariant, fontSize = 13.sp, modifier = Modifier.testTag("enrollment-status"))
            if (status.deviceName.isNotEmpty()) {
                Text(
                    buildString {
                        append(profile.name)
                        append(" · 设备 ${status.deviceName}")
                    },
                    color = MaterialTheme.colorScheme.onSurface,
                    fontSize = 12.sp,
                    modifier = Modifier.testTag("profile-name"),
                )
            }
            when (status.phase) {
                EnrollmentPhase.NOT_JOINED -> Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Button(onClick = onScan, shape = LoomButtonShape, modifier = Modifier.weight(1f).testTag("scan-invite")) { Text("扫码加入") }
                    OutlinedButton(onClick = onImportFile, shape = LoomButtonShape, modifier = Modifier.weight(1f).testTag("import-invite")) { Text("导入文件") }
                }
                EnrollmentPhase.ERROR -> if (status.canAbandonPending) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Button(onClick = onRetry, shape = LoomButtonShape, modifier = Modifier.weight(1f)) { Text("安全重试") }
                        OutlinedButton(
                            onClick = { confirmAbandon = true },
                            modifier = Modifier.weight(1f).testTag("abandon-pending"),
                            shape = LoomButtonShape,
                        ) { Text("放弃事务") }
                    }
                } else {
                    Button(
                        onClick = if (status.viewDigest.isNotEmpty()) onRefresh else onRetry,
                        modifier = Modifier.fillMaxWidth(),
                        shape = LoomButtonShape,
                    ) { Text("重新检查") }
                }
                EnrollmentPhase.READY -> OutlinedButton(onClick = onRefresh, shape = LoomButtonShape, modifier = Modifier.fillMaxWidth()) { Text("检查签名配置更新") }
                else -> Unit
            }
            if (status.phase == EnrollmentPhase.READY || status.phase == EnrollmentPhase.ERROR && status.viewDigest.isNotEmpty()) {
                OutlinedButton(onClick = onImportFile, shape = LoomButtonShape, modifier = Modifier.fillMaxWidth().testTag("import-certified-config")) {
                    Text("导入签名配置")
                }
            }
        }
    }
}

internal fun readBounded(input: InputStream, maximum: Int): ByteArray {
    require(maximum > 0) { "读取边界无效" }
    val output = ByteArrayOutputStream(minOf(maximum, 8 * 1024))
    val buffer = ByteArray(4 * 1024)
    while (true) {
        val read = input.read(buffer)
        if (read < 0) break
        if (read == 0) {
            val one = input.read()
            if (one < 0) break
            require(output.size() < maximum) { "文件超过允许大小" }
            output.write(one)
            continue
        }
        require(output.size() + read <= maximum) { "文件超过允许大小" }
        output.write(buffer, 0, read)
    }
    return output.toByteArray()
}

private fun enrollmentTitle(phase: EnrollmentPhase): String = when (phase) {
    EnrollmentPhase.CHECKING -> "正在检查"
    EnrollmentPhase.NOT_JOINED -> "尚未加入"
    EnrollmentPhase.CLAIMING -> "正在验证身份"
    EnrollmentPhase.WAITING -> "已绑定，等待配置"
    EnrollmentPhase.PULLING -> "正在拉取签名配置"
    EnrollmentPhase.READY -> "正式入网就绪"
    EnrollmentPhase.ERROR -> "加入需要处理"
}

private fun phaseText(phase: ConnectionPhase): String = when (phase) {
    ConnectionPhase.DISCONNECTED -> "未连接"
    ConnectionPhase.STARTING -> "正在连接"
    ConnectionPhase.CONNECTED -> "已连接"
    ConnectionPhase.STOPPING -> "正在断开"
    ConnectionPhase.ERROR -> "连接失败"
}
