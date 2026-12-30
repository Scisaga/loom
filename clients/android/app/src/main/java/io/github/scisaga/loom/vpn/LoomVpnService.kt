package io.github.scisaga.loom.vpn

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import android.system.OsConstants
import android.util.Log
import androidx.annotation.RequiresApi
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import androidx.core.content.getSystemService
import io.github.scisaga.libbox.BoxService
import io.github.scisaga.libbox.InterfaceUpdateListener
import io.github.scisaga.libbox.Libbox
import io.github.scisaga.libbox.LoomTCPObservationListener
import io.github.scisaga.libbox.NetworkInterface as BoxNetworkInterface
import io.github.scisaga.libbox.NetworkInterfaceIterator
import io.github.scisaga.libbox.Notification
import io.github.scisaga.libbox.PlatformInterface
import io.github.scisaga.libbox.TunOptions
import io.github.scisaga.libbox.WIFIState
import io.github.scisaga.loom.MainActivity
import io.github.scisaga.loom.R
import io.github.scisaga.loom.enrollment.EnrollmentManager
import io.github.scisaga.loom.enrollment.HealthReporter
import io.github.scisaga.loom.enrollment.ManagedProfile
import io.github.scisaga.loom.enrollment.ManagedProfileStore
import io.github.scisaga.loom.enrollment.privateCall
import io.github.scisaga.loom.profiles.ProfileCatalog
import io.github.scisaga.loom.route.ConfirmedRouteReport
import io.github.scisaga.loom.route.RouteManager
import io.github.scisaga.loom.route.SelectionSuperseded
import io.github.scisaga.loomcore.AndroidRuntimeConfig
import io.github.scisaga.loomcore.Loomcore
import io.github.scisaga.loomcore.AndroidDeviceRequest
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.time.Instant
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import org.json.JSONObject

internal data class RankedUnderlying<T>(
    val value: T,
    val rank: Int,
    val stableID: String,
)

internal fun <T> selectStableUnderlying(candidates: List<RankedUnderlying<T>>, current: T?): T? {
    val bestRank = candidates.maxOfOrNull(RankedUnderlying<T>::rank) ?: return null
    return candidates.firstOrNull { it.value == current && it.rank == bestRank }?.value
        ?: candidates.asSequence().filter { it.rank == bestRank }.minBy { it.stableID }.value
}

internal fun underlyingNetworkRank(
    validated: Boolean,
    notSuspended: Boolean,
    unmetered: Boolean,
    transportPriority: Int,
): Int? {
    if (!notSuspended) return null
    require(transportPriority in 1..4) { "underlying transport priority is invalid" }
    return (if (validated) 1_000 else 0) + (if (unmetered) 10 else 0) + transportPriority
}

internal fun networkGenerationIdentity(bootCount: Int, networkHandle: Long): String = "$bootCount:$networkHandle"

internal fun nativeObservationDelayMillis(
    retryNeeded: Boolean, deadlineWall: Long, nowWall: Long, allowedIn: Long,
): Long? {
    if (retryNeeded) return allowedIn.coerceAtLeast(1)
    if (deadlineWall == Long.MAX_VALUE) return null
    return maxOf(1, allowedIn, deadlineWall - nowWall)
}

internal class UnderlyingPublicationTracker<T> {
    private var published: T? = null

    fun builderBound(value: T?) {
        published = value
    }

    fun needsRuntimePublish(value: T?): Boolean = published != value

    fun runtimePublished(value: T?) {
        published = value
    }

    fun clear() {
        published = null
    }
}

class LoomVpnService : VpnService(), PlatformInterface {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lifecycle get() = configurationLifecycle
    // Permission writes are ordered without making lifecycle/report/stop wait
    // for native I/O. Resource preparation never owns this lock.
    private val permissionUpdates = Mutex()
    private val monitors = ConcurrentHashMap<InterfaceUpdateListener, UnderlyingMonitor>()
    private val underlyingPublicationLock = Any()
    private val underlyingPublication = UnderlyingPublicationTracker<Network>()
    private val connectivity by lazy { getSystemService<ConnectivityManager>()!! }
    @Volatile private var boxService: BoxService? = null
    @Volatile private var tunnel: ParcelFileDescriptor? = null
    // Opening the descriptor precedes route confirmation. A running reader
    // survives underlay loss, and StartLoomTun must only be called once.
    private var tunStarted = false
    @Volatile private var tunRoutesJob: Job? = null
    private var reportJob: Job? = null
    @Volatile private var runtimeReportWakeups: Channel<Unit>? = null
    @Volatile private var nativeObservationWakeups: Channel<Unit>? = null
    @Volatile private var sessionID = 0L
    @Volatile private var desiredProfileId = ""
    @Volatile private var runtimeProfileId = ""
    @Volatile private var selectedUnderlyingNetwork: Network? = null
    private val configurationBinding = MutableStateFlow<Any?>(null)
    @Volatile private var activeManagedProfile: ManagedProfile? = null
    @Volatile private var activeSourceConfig: AndroidRuntimeConfig? = null
    @Volatile private var runtimeResourcesReady = false
        set(value) {
            if (field == value) return
            field = value
            runtimeReportWakeups?.trySend(Unit)
            nativeObservationWakeups?.trySend(Unit)
        }
    @Volatile private var runtimePermissionCurrent = false
        set(value) {
            if (field == value) return
            field = value
            runtimeReportWakeups?.trySend(Unit)
            nativeObservationWakeups?.trySend(Unit)
        }
    private var resourceRetryJob: Job? = null
    @Volatile private var resourceRetryRequest: AndroidDeviceRequest? = null
    @Volatile private var permissionRequest: AndroidDeviceRequest? = null

    private data class RuntimeOwner(
        val session: Long,
        val profileID: String,
        val box: BoxService,
        val profile: ManagedProfile,
        val source: AndroidRuntimeConfig,
    )

    private fun ownsRuntime(owner: RuntimeOwner): Boolean =
        runningService === this && sessionID == owner.session && boxService === owner.box &&
            runtimeProfileId == owner.profileID && activeManagedProfile?.recordID == owner.profile.recordID &&
            activeSourceConfig === owner.source && connectionWanted(owner.profileID)

    private fun runtimeOwner(profileID: String): RuntimeOwner? {
        val profile = activeManagedProfile ?: return null
        val source = activeSourceConfig ?: return null
        val box = boxService ?: return null
        if (runtimeProfileId != profileID || !connectionWanted(profileID)) return null
        return RuntimeOwner(sessionID, profileID, box, profile, source)
    }

    private suspend fun applyRuntimeAuthorization(owner: RuntimeOwner, source: AndroidRuntimeConfig): RuntimeAuthorizationResult? =
        permissionUpdates.withLock {
            if (!currentCoroutineContext().isActive || !ownsRuntime(owner)) return@withLock null
            val request: AndroidDeviceRequest = Loomcore.newAndroidRuntimeAuthorizationRequest(owner.source, source, owner.profile.config)
            permissionRequest = request
            try {
                if (!currentCoroutineContext().isActive || !ownsRuntime(owner)) return@withLock null
                parseRuntimeAuthorization(privateCall(request::run, request::cancel).decodeToString())
            } finally {
                request.cancel()
                if (permissionRequest === request) permissionRequest = null
            }
        }

    private suspend fun retryRuntimeResources(profileID: String, prepared: RuntimeAuthorizationResult? = null,
        initializePermission: Boolean = false) = lifecycle.withLock {
        if ((!initializePermission && !shouldRetryRuntimeResources(runtimePermissionCurrent, runtimeResourcesReady)) ||
            runtimeResourcesReady || resourceRetryJob?.isActive == true) return@withLock
        val owner = runtimeOwner(profileID) ?: return@withLock
        resourceRetryJob = scope.launch {
            var request: AndroidDeviceRequest? = null
            try {
                val result = if (initializePermission) {
                    applyRuntimeAuthorization(owner, owner.source) ?: return@launch
                } else resolveRuntimeResources(prepared) {
                    val currentRequest: AndroidDeviceRequest = Loomcore.newAndroidRuntimeResourcesRequest(owner.source, owner.profile.config)
                    request = currentRequest
                    val accepted = lifecycle.withLock {
                        if (!ownsRuntime(owner) || runtimeResourcesReady || !isActive) false
                        else { resourceRetryRequest = currentRequest; true }
                    }
                    if (!accepted) return@launch
                    parseRuntimeAuthorization(privateCall(currentRequest::run, currentRequest::cancel).decodeToString())
                }
                val next = lifecycle.withLock {
                    if (!ownsRuntime(owner) || !isActive) return@withLock null
                    if (!result.retainExecution) {
                        runtimePermissionCurrent = false
                        VpnRuntime.transform { it.copy(phase = ConnectionPhase.ERROR, detail = "当前权限未确认；运行将安全停止") }
                        scope.launch { stopTunnel(preserveFailure = true) }
                        return@withLock null
                    }
                    runtimePermissionCurrent = true
                    owner.profile.copy(config = result.config).also { activeManagedProfile = it }
                } ?: return@launch
                confirmRetainedRuntime(owner, next, result.resourcesReady)
            } catch (error: CancellationException) {
                throw error
            } catch (error: Throwable) {
                if (initializePermission) {
                    lifecycle.withLock {
                        if (ownsRuntime(owner)) {
                            runtimePermissionCurrent = false
                            VpnRuntime.transform { it.copy(phase = ConnectionPhase.ERROR, detail = "初始权限未确认；运行将安全停止") }
                            scope.launch { stopTunnel(preserveFailure = true) }
                        }
                    }
                } else {
                    // Permission was confirmed before this resource-only request.
                    // A missing component cannot authorize tearing down valid flows.
                    Log.w(TAG, "按需资源尚未确认；保留当前运行并等待重试")
                }
            } finally {
                request?.cancel()
                if (resourceRetryRequest === request) resourceRetryRequest = null
            }
        }
    }

    private suspend fun confirmRetainedRuntime(owner: RuntimeOwner, next: ManagedProfile, resourcesReady: Boolean) {
        if (!lifecycle.withLock {
                if (!ownsRuntime(owner)) false else { runtimeResourcesReady = resourcesReady; true }
            }) return
        try {
            RouteManager.get(this).acceptRetainedRuntime(owner.profileID, next) {
                ownsRuntime(owner) && activeManagedProfile === next
            }
        } catch (error: CancellationException) {
            throw error
        } catch (_: SelectionSuperseded) {
            // A newer user choice owns selector confirmation on this Box.
            // Superseding the old call does not invalidate prepared resources.
            return
        } catch (error: Throwable) {
            Log.w(TAG, "当前运行尚未完成选择回读；保留连接并等待重试")
            lifecycle.withLock {
                if (ownsRuntime(owner)) runtimeResourcesReady = false
            }
            return
        }
        val current = lifecycle.withLock {
            if (!ownsRuntime(owner)) return@withLock null
            if (VpnRuntime.status.value.phase != ConnectionPhase.STARTING) {
                VpnRuntime.transform { it.copy(viewDigest = next.viewDigest, deviceName = next.deviceName,
                    detail = if (runtimeResourcesReady) "已连接" else "权限已确认；所需路径准备中") }
            }
            runtimeOwner(owner.profileID)
        } ?: return
        // The reporter may have sampled before the initial runningProfile was
        // installed. Wake its existing loop instead of restarting its children.
        requestNativeObservation(owner.profileID)
        confirmFirstSelection(current)
    }

    private fun waitForNetwork(profileID: String) {
        val status = VpnRuntime.status.value
        val waiting = status.waitingForNetwork(profileID)
        if (status == waiting) return
        VpnRuntime.update(waiting)
        updateNotification(waiting.detail)
    }

    private suspend fun confirmFirstSelection(owner: RuntimeOwner, isCurrent: () -> Boolean = { true }) {
        // The existing waiter will recheck the current owner and preference.
        if (tunRoutesJob != null) return
        val network = selectedUnderlyingNetwork
        if (network == null) {
            lifecycle.withLock {
                if (ownsRuntime(owner) && selectedUnderlyingNetwork == null) waitForNetwork(owner.profileID)
            }
            return
        }
        try {
            confirmInitialSelection(
                lifecycle,
                ready = { RouteManager.get(this).canConfirmInitialSelection(owner.profileID, owner.profile) },
                isCurrent = {
                    tunRoutesJob == null && selectedUnderlyingNetwork == network && isCurrent() &&
                        ownsRuntime(owner) && activeManagedProfile === owner.profile && runtimePermissionCurrent &&
                        VpnRuntime.status.value.let { it.phase == ConnectionPhase.STARTING && it.requestedProfileId == owner.profileID }
                },
                connected = {
                    RouteManager.get(this).confirmInitialSelection(owner.profileID, owner.profile, networkGenerationIdentity(network)) capture@{
                        if (!ownsRuntime(owner) || !runtimePermissionCurrent || selectedUnderlyingNetwork != network) return@capture
                        try {
                            if (tunnel == null) {
                                val routes = owner.profile.selectorConfig.mappedRoutes
                                owner.box.openLoomTun()
                                val descriptor = checkNotNull(tunnel) { "未建立 VPN 接口" }
                                if (routes.isNotEmpty()) {
                                    tunRoutesJob = scope.launch { confirmTunRoutes(owner, descriptor, routes) }
                                    return@capture
                                }
                            }
                            if (!tunStarted) {
                                owner.box.startLoomTun()
                                tunStarted = true
                            }
                        } catch (error: Throwable) {
                            failTunStart(owner, error)
                            return@capture
                        }
                        if (selectedUnderlyingNetwork != network) return@capture
                        connected(owner.profileID, owner.profile,
                            if (runtimeResourcesReady) "认证配置已应用并读回" else "已选路径；其余资源准备中", runtimeResourcesReady)
                    }
                },
            )
        } catch (error: CancellationException) {
            throw error
        } catch (error: Throwable) {
            Log.w(TAG, "首条选择尚未确认；等待实际回读")
        }
    }

    private fun failTunStart(owner: RuntimeOwner, error: Throwable) {
        Log.e(TAG, "start platform TUN", error)
        runtimePermissionCurrent = false
        VpnRuntime.transform { it.copy(phase = ConnectionPhase.ERROR, detail = "VPN 接口建立失败；正在停止") }
        scope.launch { stopTunnel(preserveFailure = true, expectedRuntime = owner) }
    }

    private suspend fun confirmTunRoutes(owner: RuntimeOwner, descriptor: ParcelFileDescriptor, routes: List<TunRoute>) {
        // Android can expose the VPN before netd installs its mapping routes.
        // Hold no lifecycle or selection lock while the kernel queues packets.
        val result = runCatching { check(awaitTunRoutes(routes, TunRoute::installed)) { "VPN 映射路由未就绪" } }
        currentCoroutineContext().ensureActive()
        val current = lifecycle.withLock {
            if (sessionID != owner.session || boxService !== owner.box || tunnel !== descriptor) return
            tunRoutesJob = null
            val active = runtimeOwner(owner.profileID) ?: return
            result.exceptionOrNull()?.let { failTunStart(active, it); return }
            active
        }
        // A concurrent update may have replaced the profile or withdrawn
        // permission. Re-enter the normal checks against the current readback.
        confirmFirstSelection(current)
    }

    override fun onCreate() {
        super.onCreate()
        runningService = this
        io.github.scisaga.loomcore.Loomcore.setAndroidSocketProtector(
            object : io.github.scisaga.loomcore.AndroidSocketProtector {
                override fun protectSocket(fd: Long): Boolean {
                    if (!protect(fd.toInt())) return false
                    val network = selectedUnderlyingNetwork ?: return true
                    return runCatching {
                        ParcelFileDescriptor.fromFd(fd.toInt()).use { network.bindSocket(it.fileDescriptor) }
                        true
                    }.getOrDefault(false)
                }
            },
        )
        createNotificationChannel()
        VpnRuntime.transform { it.copy(alwaysOn = alwaysOnEnabled()) }
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (boxService == null) startForeground(NOTIFICATION_ID, foregroundNotification("正在准备…"))
        when (intent?.action) {
            null, SERVICE_INTERFACE -> {
                // §8.3：sticky 重建与系统 always-on 启动都没有应用自定义 action。
                val restored = restoredProfileId()
                    ?: return rejectConnectionStart(startId, "没有可恢复的连接配置")
                desiredProfileId = restored
                projectConnectionRequest(restored, "正在恢复连接…")
                scope.launch { startTunnel(restored) }
            }
            ACTION_CONNECT -> {
                val requested = intent.getStringExtra(EXTRA_PROFILE_ID).orEmpty()
                if (!ProfileCatalog.get(this).contains(requested)) {
                    return rejectConnectionStart(startId, "连接配置不存在")
                }
                VpnConnectionPreference(this).save(true, requested)
                desiredProfileId = requested
                projectConnectionRequest(requested, "正在准备连接…")
                scope.launch { startTunnel(requested) }
            }
            ACTION_SYNC_SYSTEM_POLICY -> {
                val alwaysOn = alwaysOnEnabled()
                VpnRuntime.transform { it.copy(alwaysOn = alwaysOn) }
                if (desiredProfileId.isBlank() && boxService == null && tunnel == null) {
                    stopIdleForeground(startId)
                } else {
                    val detail = VpnRuntime.status.value.detail
                    updateNotification(if (alwaysOn) "始终开启 · $detail" else detail)
                }
            }
            ACTION_DISCONNECT -> {
                val target = intent.getStringExtra(EXTRA_PROFILE_ID)
                if (target != null && target != desiredProfileId.ifBlank { runtimeProfileId }) {
                    if (desiredProfileId.isEmpty() && boxService == null && tunnel == null) stopIdleForeground(startId)
                    return vpnServiceRestartMode(desiredProfileId.isNotBlank())
                }
                if (!shouldOfferAppDisconnect(alwaysOnEnabled())) {
                    // Android 的始终开启策略是期望态来源；应用内断开不能与系统策略对打。
                    desiredProfileId = desiredProfileId
                        .takeIf(ProfileCatalog.get(this)::contains)
                        ?: runtimeProfileId.takeIf(ProfileCatalog.get(this)::contains)
                        ?: restoredProfileId()
                        ?: return rejectConnectionStart(startId, "始终开启 VPN 没有可用的连接配置")
                    VpnConnectionPreference(this).save(true, desiredProfileId)
                    VpnRuntime.transform { it.copy(alwaysOn = true) }
                    updateNotification("始终开启 · ${VpnRuntime.status.value.detail}")
                    if (boxService == null) {
                        val profileID = desiredProfileId
                        projectConnectionRequest(profileID, "正在恢复始终开启 VPN…")
                        scope.launch { startTunnel(profileID) }
                    }
                } else {
                    VpnConnectionPreference(this).save(false, desiredProfileId)
                    desiredProfileId = ""
                    scope.launch { stopTunnel(stopStartId = startId) }
                }
            }
            else -> stopIdleForeground(startId)
        }
        // §8.3：连接是用户明确发出的长期请求；主动断开已在返回前清除该请求。
        return vpnServiceRestartMode(desiredProfileId.isNotBlank())
    }

    override fun onBind(intent: Intent): IBinder? = super.onBind(intent)

    override fun onRevoke() {
        VpnConnectionPreference(this).save(false, desiredProfileId)
        desiredProfileId = ""
        scope.launch {
            stopTunnel()
            stopSelf()
        }
    }

    override fun onDestroy() {
        desiredProfileId = ""
        runBlocking(Dispatchers.IO) {
            stopTunnel(preserveFailure = true)
            lifecycle.withLock { if (runningService === this@LoomVpnService) runningService = null }
        }
        scope.cancel()
        io.github.scisaga.loomcore.Loomcore.setAndroidSocketProtector(null)
        super.onDestroy()
    }

    private suspend fun startTunnel(profileID: String, expectedSession: Long? = null) = lifecycle.withLock {
        if (expectedSession != null && expectedSession != sessionID) return@withLock
        if (!connectionWanted(profileID)) return@withLock
        if (canReuseVpnRuntime(boxService != null, runtimeProfileId == profileID,
                activeManagedProfile != null, VpnRuntime.status.value.phase)) return@withLock
        val cleanup = runCatching { if (boxService != null || tunnel != null) closeResources() }
        if (cleanup.isFailure) {
            desiredProfileId = ""
            VpnConnectionPreference(this).save(false, profileID)
            VpnRuntime.update(VpnStatus(phase = ConnectionPhase.ERROR, requestedProfileId = profileID,
                detail = "旧运行清理未确认；未启动新连接：${cleanup.exceptionOrNull()?.message}", alwaysOn = alwaysOnEnabled()))
            EnrollmentManager.get(this).reportRuntimeOutcome(profileID)
            return@withLock
        }
        startTunnelLocked(profileID)
    }

    private suspend fun startTunnelLocked(profileID: String) {
        val catalog = ProfileCatalog.get(this)
        check(catalog.contains(profileID)) { "连接配置不存在" }
        runtimeProfileId = profileID
        // A queued disconnect may have removed foreground state while a newer
        // connect command was waiting for the lifecycle mutex.
        VpnRuntime.update(
            VpnStatus(
                phase = ConnectionPhase.STARTING,
                detail = "正在验签并准备连接…",
                requestedProfileId = profileID,
                alwaysOn = alwaysOnEnabled(),
            ),
        )
        startForeground(NOTIFICATION_ID, foregroundNotification("正在连接…"))
        try {
            if (boxService != null || tunnel != null) closeResources()
            if (EnrollmentManager.get(this).internetRangeContentPending(profileID)) {
                runtimeProfileId = ""
                waitForInternetRangeContent(profileID)
                return
            }
            runtimeProfileId = profileID
            val profile = checkNotNull(EnrollmentManager.get(this).currentProfile(profileID)) {
                "请先通过私有 Enrollment 完成正式入网"
            }
            val prepared = activateCertified(profileID, profile)
            ensureConnectionWanted(profileID)
            activeManagedProfile = prepared
            runtimePermissionCurrent = false
            runtimeResourcesReady = false
            VpnRuntime.transform { it.copy(detail = "正在确认权限和首条路径…") }
            startReporter(profileID)
            scope.launch { retryRuntimeResources(profileID, initializePermission = true) }
        } catch (error: Throwable) {
            Log.e(TAG, "start tunnel", error)
            val cleanupError = runCatching { closeResources() }.exceptionOrNull()
            if (cleanupError != null) error.addSuppressed(cleanupError)
            if (!connectionWanted(profileID)) return
            VpnConnectionPreference(this).save(false, profileID)
            desiredProfileId = ""
            VpnRuntime.update(
                VpnStatus(
                    phase = ConnectionPhase.ERROR,
                    detail = error.message ?: error.javaClass.simpleName,
                    requestedProfileId = profileID,
                    alwaysOn = alwaysOnEnabled(),
                ),
            )
            updateNotification("连接失败")
            EnrollmentManager.get(this).reportRuntimeOutcome(profileID)
            stopForegroundCompat()
            stopSelf()
        }
    }

    private fun waitForInternetRangeContent(profileID: String) {
        VpnRuntime.update(VpnStatus(phase = ConnectionPhase.STARTING, requestedProfileId = profileID,
            detail = "正在获取当前认证范围", alwaysOn = alwaysOnEnabled()))
        updateNotification("正在获取当前认证范围")
        val pendingSession = sessionID
        val enrollment = EnrollmentManager.get(this)
        reportJob?.cancel()
        reportJob = scope.launch {
            val ready = awaitInternetRangeContent(
                current = { sessionID == pendingSession && connectionWanted(profileID) },
                available = { runCatching { !enrollment.internetRangeContentPending(profileID) }.getOrDefault(false) },
                fetch = { round -> enrollment.refreshConfigurationInBackground(profileID, round) },
            )
            if (ready) scope.launch { startTunnel(profileID, pendingSession) }
        }
    }

    private suspend fun activateCertified(profileID: String, profile: ManagedProfile): ManagedProfile {
        ensureConnectionWanted(profileID)
        val routing = RouteManager.get(this)
        val active = connectivity.activeNetwork
        val activeCapabilities = active?.let(connectivity::getNetworkCapabilities)
        val websiteNetwork = if (profile.hasWebsite) checkNotNull(preparationNetwork()) {
            "网站入口准备需要可用的底层网络"
        } else null
        if (websiteNetwork != null) bindUnderlyingNetwork(websiteNetwork)
        val initialNetwork = websiteNetwork ?: active?.takeIf {
            activeCapabilities?.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN) == true
        }
        routing.beginNetworkGeneration(profileID, initialNetwork?.let(::networkGenerationIdentity))
        ensureConnectionWanted(profileID)
        val prepared = EnrollmentManager.get(this).prepareRuntimeProfile(profileID)
        check(prepared.viewDigest == profile.viewDigest) { "准备运行时认证配置已变化" }
        check(websiteNetwork == null || preparationNetwork() == websiteNetwork) { "准备网站入口时底层网络已变化，请重试" }
        ensureConnectionWanted(profileID)
        routing.checkConfiguration(profileID, prepared)
        ensureConnectionWanted(profileID)
        activate(checkNotNull(prepared.nativeConfig))
        check(websiteNetwork == null || selectedUnderlyingNetwork == websiteNetwork) { "启动网站入口时底层网络已变化，请重试" }
        // The monitor can select a different interface synchronously during
        // Box startup, before there is a running profile to notify.
        selectedUnderlyingNetwork?.takeIf { it != initialNetwork }?.let {
            routing.beginNetworkGeneration(profileID, networkGenerationIdentity(it))
        }
        ensureConnectionWanted(profileID)
        activeSourceConfig = checkNotNull(profile.nativeConfig)
        // The same Box owns cancellable first-route reconciliation after the
        // lifecycle lock is released. No TUN exists before selector readback.
        return prepared
    }

    private fun connectionWanted(profileID: String): Boolean =
        profileID.isNotBlank() && desiredProfileId == profileID

    private fun projectConnectionRequest(profileID: String, detail: String) {
        VpnRuntime.transform { current ->
            val switching = current.activeProfileId.isNotBlank() && current.activeProfileId != profileID
            current.copy(
                phase = if (current.phase == ConnectionPhase.CONNECTED && current.activeProfileId.isNotBlank()) {
                    ConnectionPhase.CONNECTED
                } else {
                    ConnectionPhase.STARTING
                },
                requestedProfileId = profileID,
                detail = if (switching) "正在切换连接配置…" else detail,
            )
        }
    }

    private fun ensureConnectionWanted(profileID: String) {
        if (!connectionWanted(profileID)) throw CancellationException("连接请求已取消或已切换")
    }

    private fun connected(profileID: String, profile: ManagedProfile, detail: String, resourcesReady: Boolean) {
        ensureConnectionWanted(profileID)
        VpnRuntime.update(
            VpnStatus(
                phase = ConnectionPhase.CONNECTED,
                detail = detail,
                requestedProfileId = profileID,
                activeProfileId = profileID,
                deviceName = profile.deviceName,
                viewDigest = profile.viewDigest,
                dnsProbe = "未知：尚无认证目标观测",
                httpsProbe = "未知：尚无认证目标观测",
                alwaysOn = alwaysOnEnabled(),
            ),
        )
        updateNotification("已连接 · $detail")
        runtimeReportWakeups?.trySend(Unit)
        activeManagedProfile = profile
        runtimeResourcesReady = resourcesReady
        runtimePermissionCurrent = true
    }

    private fun allowNodeReceiving(): Boolean =
        getSystemService<PowerManager>()?.isInteractive != false || VpnConnectionPreference(this).keepScreenOffInbound()

    @Synchronized
    private fun activate(config: AndroidRuntimeConfig) {
        // libbox can register its interface monitor synchronously from start().
        // Publish the new generation first so those callbacks belong to this
        // service instance instead of becoming stale as soon as start returns.
        sessionID++
        val candidate = Libbox.newLoomService(config, this)
        boxService = candidate
        try {
            candidate.setLoomReceiving(allowNodeReceiving())
            // newService parses the configuration and constructs the real Box.
            // Prepare its control plane before requesting Android VPN ownership.
            candidate.startLoom()
        } catch (error: Throwable) {
            // Box.Start closes its instance before returning a startup error.
            // Close the wrapper too, then let closeResources release our TUN
            // and monitors without attempting to close that instance again.
            runCatching { candidate.close() }.onFailure { Log.w(TAG, "close failed startup wrapper", it) }
            boxService = null
            throw error
        }
    }

    private fun startReporter(profileID: String) {
        reportJob?.cancel()
        val nativeBox = boxService ?: return
        val nativeWakeups = Channel<Unit>(Channel.CONFLATED)
        val reportWakeups = Channel<Unit>(Channel.CONFLATED)
        runtimeReportWakeups = reportWakeups
        nativeObservationWakeups = nativeWakeups
        val reporterSession = sessionID
        fun activeSession(): Boolean = reporterSession == sessionID && boxService === nativeBox && runtimeProfileId == profileID &&
            VpnRuntime.status.value.phase in setOf(ConnectionPhase.STARTING, ConnectionPhase.CONNECTED)
        reportJob = scope.launch {
            val reporter = HealthReporter(this@LoomVpnService, profileID)
            val routing = RouteManager.get(this@LoomVpnService)
            val routeStatus = routing.runtimeStatus(profileID)
            launch {
                fun updateReceiving() {
                    if (activeSession()) nativeBox.setLoomReceiving(allowNodeReceiving())
                }
                val receiver = object : BroadcastReceiver() {
                    override fun onReceive(context: Context, intent: Intent) {
                        if (intent.action != Intent.ACTION_TIME_CHANGED) updateReceiving()
                        if (intent.action != Intent.ACTION_SCREEN_OFF) nativeWakeups.trySend(Unit)
                    }
                }
                val filter = IntentFilter(Intent.ACTION_SCREEN_ON).apply {
                    addAction(Intent.ACTION_SCREEN_OFF)
                    addAction(Intent.ACTION_TIME_CHANGED)
                }
                ContextCompat.registerReceiver(this@LoomVpnService, receiver, filter, ContextCompat.RECEIVER_NOT_EXPORTED)
                try {
                    // Reconcile a screen change between Box creation and registration.
                    updateReceiving()
                    awaitCancellation()
                } finally {
                    unregisterReceiver(receiver)
                }
            }
            launch {
                var lastConfirmation: Triple<ConfirmedRouteReport, String, Boolean>? = null
                var lastSelectionReady: Boolean? = null
                routeStatus.collect {
                    if (!activeSession()) return@collect
                    val selectionReady = !it.busy && !it.blocked && it.confirmedReport?.complete == true
                    if (selectionReady != lastSelectionReady) {
                        lastSelectionReady = selectionReady
                        nativeWakeups.trySend(Unit)
                    }
                    if (!it.busy) it.confirmedReport?.let { report ->
                        val confirmation = Triple(report, it.networkGeneration, runtimeResourcesReady && runtimePermissionCurrent)
                        if (confirmation != lastConfirmation) {
                            lastConfirmation = confirmation
                            reportWakeups.trySend(Unit)
                            nativeWakeups.trySend(Unit)
                        }
                    }
                    if (VpnRuntime.status.value.phase != ConnectionPhase.STARTING) return@collect
                    runtimeOwner(profileID)?.let { owner -> confirmFirstSelection(owner) }
                }
            }
            // A confirmed change wakes the reporter. No periodic access heartbeat.
            // All children belong to this VPN session and cancel with it.
            launch {
                // Connection startup produces several intermediate snapshots.
                // connected() signals after the first usable selection. Startup
                // failures and stop are reported by their own lifecycle owner.
                while (activeSession() && VpnRuntime.status.value.phase == ConnectionPhase.STARTING) {
                    reportWakeups.receive()
                }
                runtimeReportLoop(reportWakeups, REPORT_RETRY_MS, current = { activeSession() }) {
                    val reportedProfile = activeManagedProfile?.recordID
                    val reportedReady = runtimeResourcesReady
                    val report = runCatching { reporter.send() }
                    currentCoroutineContext().ensureActive()
                    if (isActive && activeSession() && activeManagedProfile?.recordID == reportedProfile && runtimeResourcesReady == reportedReady) {
                        VpnRuntime.transform { it.copy(trustedReport = if (report.isSuccess) "签名上报成功" else "失败；将重试") }
                    }
                    report.isSuccess
                }
            }
            val nativeWatch = if (activeManagedProfile?.selectorScopes?.contains("access") == true) {
                runCatching { nativeBox.watchLoomTCPObservations() }.getOrNull()
            } else null
            val watchingNative = AtomicBoolean(nativeWatch != null)
            if (nativeWatch != null) launch {
                try {
                    privateCall({
                        nativeWatch.observe(LoomTCPObservationListener {
                            if (activeManagedProfile?.selectorScopes?.contains("access") == true) {
                                nativeWakeups.trySend(Unit)
                            }
                        })
                    }, nativeWatch::close)
                } catch (cancelled: CancellationException) {
                    throw cancelled
                } catch (_: Exception) {
                    Log.w(TAG, "本机 TCP 变更通知暂不可用")
                } finally {
                    nativeWatch.close()
                    watchingNative.set(false)
                    nativeWakeups.trySend(Unit)
                }
            }
            launch {
                // Local TCP results have a short failure lifetime. Consume
                // them independently of reports and remote measurement work.
                var pending = true
                var nextWall = 0L
                var nextAllowed = 0L
                while (isActive && activeSession()) {
                    val status = routeStatus.value
                    val elapsed = SystemClock.elapsedRealtime()
                    val wall = System.currentTimeMillis()
                    val stable = runtimeResourcesReady && runtimePermissionCurrent && !status.busy &&
                        !status.blocked && status.confirmedReport?.complete == true
                    val pollNative = !watchingNative.get() && activeManagedProfile?.selectorScopes?.contains("access") != false
                    val due = pending || !stable || pollNative || nextWall <= wall
                    if (due && elapsed >= nextAllowed) {
                        if (!runtimeResourcesReady) retryRuntimeResources(profileID)
                        val profile = activeManagedProfile
                        nextWall = if (profile == null) 0L else runCatching {
                            if (routing.refreshNativeObservations(profileID, profile)) {
                                routing.nativeObservationDeadline(profileID, profile)
                            } else System.currentTimeMillis() + NATIVE_RETRY_MS
                        }.onFailure { Log.w(TAG,"本机连接结果未应用；下轮重读",it) }
                            .getOrElse { System.currentTimeMillis() + NATIVE_RETRY_MS }
                        pending = false
                        nextAllowed = SystemClock.elapsedRealtime() + NATIVE_RETRY_MS
                    }
                    val allowedIn = nextAllowed - SystemClock.elapsedRealtime()
                    val delay = nativeObservationDelayMillis(
                        pending || !stable || pollNative, nextWall, System.currentTimeMillis(), allowedIn,
                    )
                    val signaled = if (delay == null) {
                        nativeWakeups.receive()
                        true
                    } else {
                        withTimeoutOrNull(delay) { nativeWakeups.receive() } != null
                    }
                    pending = pending || signaled
                }
            }
            launch {
                val enrollment = EnrollmentManager.get(this@LoomVpnService)
                runtimeConfigurationLoop(configurationBinding, ::activeSession) { round, next ->
                    enrollment.refreshConfigurationInBackground(profileID, round, next)
                }
            }
        }
    }

    private suspend fun stopTunnel(stopStartId: Int? = null, preserveFailure: Boolean = false,
        expectedRuntime: RuntimeOwner? = null) = lifecycle.withLock {
        if (expectedRuntime != null && (sessionID != expectedRuntime.session || boxService !== expectedRuntime.box ||
                runtimeProfileId != expectedRuntime.profileID)) return@withLock
        if (stopStartId != null && desiredProfileId.isNotBlank()) return@withLock
        val stoppedProfileId = runtimeProfileId
        val stopped = VpnRuntime.status.value.takeIf { preserveFailure && it.phase == ConnectionPhase.ERROR }
            ?.copy(activeProfileId = "") ?: VpnStatus()
        try {
            if (boxService == null && tunnel == null) {
                VpnRuntime.update(stopped)
            } else {
                VpnRuntime.transform { it.copy(phase = ConnectionPhase.STOPPING, detail = "正在释放网络资源…") }
                val cleanup = runCatching { closeResources() }
                if (cleanup.isSuccess) VpnRuntime.update(stopped)
                else Log.e(TAG, "stop tunnel cleanup remains unconfirmed", cleanup.exceptionOrNull())
            }
        } finally {
            // The session reporter ended with this runtime. The application
            // scope reads the actual stopped/error state after releasing this
            // lock; destroying the VPN service must not cancel that report.
            if (stoppedProfileId.isNotBlank()) EnrollmentManager.get(this).reportRuntimeOutcome(stoppedProfileId)
        }
        // Only remove foreground state when this stop is still the newest
        // command. A newer queued connect must inherit a valid foreground
        // service until startTunnelLocked refreshes its notification.
        if (stopStartId == null) {
            stopForegroundCompat()
        } else if (stopSelfResult(stopStartId)) {
            stopForegroundCompat()
        }
    }

    private suspend fun closeResources() {
        val stoppedProfileId = runtimeProfileId
        sessionID++
        tunRoutesJob?.cancel()
        tunRoutesJob = null
        tunStarted = false
        runtimeResourcesReady = false
        runtimePermissionCurrent = false
        permissionRequest?.cancel()
        resourceRetryRequest?.cancel()
        val pendingResources = resourceRetryJob
        pendingResources?.cancel()
        resourceRetryJob = null
        resourceRetryRequest = null
        reportJob?.cancel()
        reportJob = null
        nativeObservationWakeups = null
        runtimeReportWakeups = null
        synchronized(this) {
            activeManagedProfile = null
            activeSourceConfig = null
        }
        monitors.entries.toList().forEach { (listener, monitor) ->
            removeUnderlyingMonitor(listener, monitor)
        }
        bindUnderlyingNetwork(null)
        synchronized(underlyingPublicationLock) { underlyingPublication.clear() }
        val boxClosed = runCatching { boxService?.close() }
        val tunnelClosed = runCatching { tunnel?.close() }
        // No permission writer acquires lifecycle while holding this mutex.
        // Cancellation reaches native I/O; joining the mutex proves Run exited.
        permissionUpdates.withLock { }
        pendingResources?.join()
        if (boxClosed.isSuccess) boxService = null
        if (tunnelClosed.isSuccess) tunnel = null
        val routingStopped = runCatching {
            if (stoppedProfileId.isNotBlank()) RouteManager.get(this).tunnelStopped(stoppedProfileId)
        }
        if (boxClosed.isFailure || tunnelClosed.isFailure || routingStopped.isFailure) {
            VpnRuntime.transform {
                it.copy(phase = ConnectionPhase.ERROR, activeProfileId = "", detail = "旧运行清理未确认；已停止配置切换")
            }
            boxClosed.getOrThrow()
            tunnelClosed.getOrThrow()
            routingStopped.getOrThrow()
        }
        runtimeProfileId = ""
    }

    private fun stopForegroundCompat() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) stopForeground(STOP_FOREGROUND_REMOVE) else {
            @Suppress("DEPRECATION")
            stopForeground(true)
        }
    }

    private fun stopIdleForeground(startId: Int) {
        if (desiredProfileId.isBlank() && boxService == null && tunnel == null && stopSelfResult(startId)) {
            stopForegroundCompat()
        }
    }

    override fun usePlatformAutoDetectInterfaceControl(): Boolean = true

    override fun autoDetectInterfaceControl(fd: Int) {
        check(protect(fd)) { "android: protect libbox socket failed" }
    }

    override fun openTun(options: TunOptions): Int {
        check(prepare(this) == null) { "android: missing VPN permission" }
        check(tunnel == null) { "android: TUN already open" }
        check(!options.includePackage.hasNext() && !options.excludePackage.hasNext()) {
            "[Stage 1] package routing is not enabled"
        }

        val sessionName = runtimeProfileId.takeIf(String::isNotBlank)
            ?.let { runCatching { ProfileCatalog.get(this).name(it) }.getOrNull() }
            ?.let { "Loom · $it" }
            ?: "Loom"
        val builder = Builder().setSession(sessionName).setMtu(options.mtu)
        val builderUnderlying = selectedUnderlyingNetwork
        builderUnderlying?.let { builder.setUnderlyingNetworks(arrayOf(it)) }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) builder.setMetered(false)

        addAddresses(builder, options)
        if (options.autoRoute) {
            options.dnsServerAddress?.value?.takeIf { it.isNotBlank() }?.let(builder::addDnsServer)
            addRoutes(builder, options)
        }
        val descriptor = checkNotNull(builder.establish()) { "android: VPN permission revoked while opening TUN" }
        synchronized(underlyingPublicationLock) { underlyingPublication.builderBound(builderUnderlying) }
        tunnel = descriptor
        publishUnderlyingNetwork(selectedUnderlyingNetwork)
        return descriptor.fd
    }

    private fun addAddresses(builder: Builder, options: TunOptions) {
        val ipv4 = options.inet4Address
        while (ipv4.hasNext()) ipv4.next().also {
            builder.addAddress(it.address(), it.prefix())
        }
        val ipv6 = options.inet6Address
        while (ipv6.hasNext()) ipv6.next().also {
            builder.addAddress(it.address(), it.prefix())
        }
    }

    private fun addRoutes(builder: Builder, options: TunOptions) {
        // libbox has already subtracted exclusions from the positively selected
        // capture ranges. Use that same result on every Android version: sending
        // exclusions again can reject loopback prefixes in Builder.excludeRoute.
        // An empty family has no captured routes; it must not become a default.
        forEachCaptureRoute(options.routeRanges) { address, prefix -> builder.addRoute(address, prefix) }
    }

    override fun useProcFS(): Boolean = Build.VERSION.SDK_INT < Build.VERSION_CODES.Q

    override fun findConnectionOwner(
        ipProtocol: Int,
        sourceAddress: String,
        sourcePort: Int,
        destinationAddress: String,
        destinationPort: Int,
    ): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            error("connection owner needs Android 10")
        }
        return findConnectionOwnerApi29(
            ipProtocol,
            sourceAddress,
            sourcePort,
            destinationAddress,
            destinationPort,
        )
    }

    @RequiresApi(Build.VERSION_CODES.Q)
    private fun findConnectionOwnerApi29(
        ipProtocol: Int,
        sourceAddress: String,
        sourcePort: Int,
        destinationAddress: String,
        destinationPort: Int,
    ): Int {
        val uid = connectivity.getConnectionOwnerUid(
            ipProtocol,
            InetSocketAddress(sourceAddress, sourcePort),
            InetSocketAddress(destinationAddress, destinationPort),
        )
        check(uid >= 0) { "android: connection owner not found" }
        return uid
    }

    override fun packageNameByUid(uid: Int): String =
        packageManager.getPackagesForUid(uid)?.firstOrNull().orEmpty()

    override fun uidByPackageName(name: String): Int = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        packageManager.getApplicationInfo(name, PackageManager.ApplicationInfoFlags.of(0)).uid
    } else {
        @Suppress("DEPRECATION")
        packageManager.getApplicationInfo(name, 0).uid
    }

    override fun startDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        val monitor = UnderlyingMonitor(sessionID)
        monitor.callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                refreshUnderlyingNetwork(listener, monitor, available = network)
            }

            override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
                refreshUnderlyingNetwork(listener, monitor, network = network, capabilities = capabilities)
            }

            override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) =
                refreshUnderlyingNetwork(listener, monitor, network = network, linkProperties = linkProperties)

            override fun onLost(network: Network) {
                refreshUnderlyingNetwork(listener, monitor, lost = network)
            }
        }
        if (monitors.putIfAbsent(listener, monitor) != null) return
        try {
            val request = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            synchronized(monitor) {
                if (monitor.session != sessionID || monitors[listener] !== monitor) return
                connectivity.registerNetworkCallback(request, monitor.callback)
                monitor.registered = true
            }
            seedUnderlyingNetworks(listener, monitor)
            if (monitor.session != sessionID || monitors[listener] !== monitor) {
                removeUnderlyingMonitor(listener, monitor)
            }
        } catch (error: Throwable) {
            removeUnderlyingMonitor(listener, monitor)
            throw error
        }
    }

    override fun closeDefaultInterfaceMonitor(listener: InterfaceUpdateListener) {
        monitors[listener]?.let { removeUnderlyingMonitor(listener, it) }
    }

    private fun removeUnderlyingMonitor(listener: InterfaceUpdateListener, monitor: UnderlyingMonitor) {
        val unregister = synchronized(monitor) {
            monitors.remove(listener, monitor)
            val shouldUnregister = monitor.registered && !monitor.unregistered
            monitor.unregistered = true
            shouldUnregister
        }
        if (unregister) runCatching { connectivity.unregisterNetworkCallback(monitor.callback) }
    }

    private fun refreshUnderlyingNetwork(
        listener: InterfaceUpdateListener,
        monitor: UnderlyingMonitor,
        available: Network? = null,
        lost: Network? = null,
        network: Network? = null,
        capabilities: NetworkCapabilities? = null,
        linkProperties: LinkProperties? = null,
        seeded: List<SeededUnderlying>? = null,
    ) = synchronized(monitor) {
        if (monitor.session != sessionID || monitors[listener] !== monitor) return@synchronized
        val priorAddresses = monitor.snapshots.mapValues { (_, snapshot) -> snapshot.linkProperties?.linkAddresses?.toSet() }
        lost?.let {
            monitor.snapshots.remove(it)
            monitor.lostNetworks.add(it)
            monitor.callbackNetworks.add(it)
        }
        available?.let {
            monitor.lostNetworks.remove(it)
            monitor.callbackNetworks.add(it)
            monitor.snapshots.putIfAbsent(it, UnderlyingSnapshot())
        }
        network?.takeUnless(monitor.lostNetworks::contains)?.let {
            monitor.callbackNetworks.add(it)
            val snapshot = monitor.snapshots.getOrPut(it, ::UnderlyingSnapshot)
            capabilities?.let { value -> snapshot.capabilities = value }
            linkProperties?.let { value -> snapshot.linkProperties = value }
        }
        seeded?.asSequence()
            ?.filterNot { it.network in monitor.lostNetworks || it.network in monitor.callbackNetworks }
            ?.forEach {
                monitor.snapshots[it.network] = UnderlyingSnapshot(it.capabilities, it.linkProperties)
            }
        val candidates = monitor.snapshots
            .asSequence()
            .mapNotNull { (candidateNetwork, snapshot) -> underlyingCandidate(candidateNetwork, snapshot) }
            .toList()
        val localAddressesChanged = priorAddresses != monitor.snapshots.mapValues { (_, snapshot) -> snapshot.linkProperties?.linkAddresses?.toSet() }
        val selectedNetwork = selectStableUnderlying(
            candidates.map { RankedUnderlying(it.network, it.rank, it.network.toString()) },
            monitor.selected,
        )
        val selected = candidates.firstOrNull { it.network == selectedNetwork }

        if (monitor.session != sessionID || monitors[listener] !== monitor) return@synchronized
        monitor.selected = selected?.network
        val selectedAddressesChanged = selected?.network?.let {
            priorAddresses[it] != monitor.snapshots[it]?.linkProperties?.linkAddresses?.toSet()
        } == true
        bindUnderlyingNetwork(selected?.network, selectedAddressesChanged)
        if (tunnel != null) publishUnderlyingNetwork(selected?.network)
        val selectionChanged = !monitor.notified || monitor.lastSelection != selected
        monitor.notified = true
        monitor.lastSelection = selected
        val refreshLocalNetwork = localAddressesChanged && activeManagedProfile?.hasLocalNetwork == true
        if (!selectionChanged && !refreshLocalNetwork) return@synchronized
        if (selected != null) {
            activeManagedProfile?.let { profile ->
                val profileID = runtimeProfileId
                if (profileID.isBlank()) return@let
                val callbackSession = sessionID
                val recordID = profile.recordID
                scope.launch {
                    runCatching {
                        val owner = lifecycle.withLock {
                            if (callbackSession != sessionID ||
                                runtimeProfileId != profileID ||
                                activeManagedProfile?.recordID != recordID ||
                                selectedUnderlyingNetwork != selected.network ||
                                !connectionWanted(profileID)
                            ) return@withLock null
                            runtimeOwner(profileID)
                        } ?: return@runCatching
                        val routing = RouteManager.get(this@LoomVpnService)
                        val isCurrent = { ownsRuntime(owner) && selectedUnderlyingNetwork == selected.network }
                        val generationChanged = routing.beginNetworkGeneration(
                            profileID, networkGenerationIdentity(selected.network), isCurrent,
                        )
                        if (refreshLocalNetwork || generationChanged && profile.requiresUnderlayReadback) {
                            val retained = lifecycle.withLock {
                                if (!isCurrent()) return@withLock false
                                val next = runCatching {
                                    EnrollmentManager.get(this@LoomVpnService).prepareRuntimeProfile(profileID)
                                }.getOrNull()
                                // Keep the same TUN and app connections when the
                                // website exclusions and LAN boundaries agree.
                                if (next?.viewDigest == owner.profile.viewDigest && next.config == owner.profile.config) {
                                    return@withLock true
                                }
                                if (isCurrent()) startTunnelLocked(profileID)
                                false
                            }
                            if (!retained) return@runCatching
                        }
                        if (generationChanged) {
                            val active = lifecycle.withLock {
                                if (!isCurrent() || !runtimePermissionCurrent) return@withLock null
                                runtimeResourcesReady = false
                                activeManagedProfile
                            } ?: return@runCatching
                            // A concurrent resource update can replace the profile
                            // on this same Box. Only its current projection may
                            // take the selector turn. Do I/O outside lifecycle.
                            routing.applyToRunning(profileID, active) {
                                isCurrent() && runtimePermissionCurrent && activeManagedProfile === active
                            }
                            val current = lifecycle.withLock {
                                if (!isCurrent() || !runtimePermissionCurrent) return@withLock null
                                VpnRuntime.transform { it.copy(dnsProbe = "未知：网络已变化", httpsProbe = "未知：网络已变化") }
                                startReporter(profileID)
                                runtimeOwner(profileID)
                            } ?: return@runCatching
                            confirmFirstSelection(current, isCurrent)
                        } else if (VpnRuntime.status.value.phase == ConnectionPhase.STARTING) {
                            // The same network can resume after a suspension.
                            confirmFirstSelection(owner, isCurrent)
                        }
                    }.onFailure { Log.w(TAG, "network-generation route apply failed", it) }
                }
            }
        }
        if (selected == null) {
            scope.launch {
                lifecycle.withLock {
                    if (monitor.session == sessionID && monitors[listener] === monitor &&
                        selectedUnderlyingNetwork == null && connectionWanted(runtimeProfileId)) {
                        waitForNetwork(runtimeProfileId)
                    }
                }
            }
            listener.updateDefaultInterface("", -1, false, false)
        } else {
            listener.updateDefaultInterface(selected.name, selected.index, selected.metered, false)
        }
    }

    private fun networkGenerationIdentity(network: Network): String {
        val boot = Settings.Global.getInt(contentResolver, Settings.Global.BOOT_COUNT, -1)
        return networkGenerationIdentity(boot, network.networkHandle)
    }

    @Suppress("DEPRECATION")
    private fun preparationNetwork(): Network? {
        val candidates = connectivity.allNetworks.mapNotNull { network ->
            underlyingCandidate(network, UnderlyingSnapshot(
                connectivity.getNetworkCapabilities(network), connectivity.getLinkProperties(network),
            ))
        }
        return selectStableUnderlying(
            candidates.map { RankedUnderlying(it.network, it.rank, it.network.toString()) },
            selectedUnderlyingNetwork,
        )
    }

    @Suppress("DEPRECATION")
    private fun seedUnderlyingNetworks(listener: InterfaceUpdateListener, monitor: UnderlyingMonitor) {
        val snapshots = connectivity.allNetworks.map { network ->
            SeededUnderlying(
                network = network,
                capabilities = connectivity.getNetworkCapabilities(network),
                linkProperties = connectivity.getLinkProperties(network),
            )
        }
        refreshUnderlyingNetwork(listener, monitor, seeded = snapshots)
    }

    private fun publishUnderlyingNetwork(network: Network?) {
        synchronized(underlyingPublicationLock) {
            if (!underlyingPublication.needsRuntimePublish(network)) return
            runCatching { setUnderlyingNetworks(network?.let { arrayOf(it) }) }
                .onFailure { Log.w(TAG, "publish selected VPN underlying network", it) }
                .onSuccess { published ->
                    if (published) {
                        underlyingPublication.runtimePublished(network)
                    } else {
                        Log.w(TAG, "android: failed to publish selected VPN underlying network")
                    }
                }
        }
    }

    private fun bindUnderlyingNetwork(network: Network?, addressesChanged: Boolean = false) {
        synchronized(underlyingPublicationLock) {
            if (selectedUnderlyingNetwork == network && !addressesChanged) return
            // Only a completed socket binding can start another wait.
            configurationBinding.value = null
            Loomcore.resetAndroidEndpointDNS(false)
            selectedUnderlyingNetwork = network
            if (network != null) {
                Loomcore.resetAndroidEndpointDNS(true)
                configurationBinding.value = Any()
            }
        }
    }

    private fun underlyingCandidate(network: Network, snapshot: UnderlyingSnapshot): UnderlyingCandidate? {
        val capabilities = snapshot.capabilities ?: return null
        if (!capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) ||
            !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
        ) return null
        val notSuspended = Build.VERSION.SDK_INT < Build.VERSION_CODES.P ||
            capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_SUSPENDED)
        val name = snapshot.linkProperties?.interfaceName ?: return null
        val index = runCatching { NetworkInterface.getByName(name)?.index }.getOrNull() ?: return null
        val transportPriority = when {
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> 4
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> 3
            capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> 2
            else -> 1
        }
        val rank = underlyingNetworkRank(
            validated = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED),
            notSuspended = notSuspended,
            unmetered = capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED),
            transportPriority = transportPriority,
        ) ?: return null
        return UnderlyingCandidate(
            network = network,
            name = name,
            index = index,
            metered = !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED),
            rank = rank,
        )
    }

    @Suppress("DEPRECATION")
    override fun getInterfaces(): NetworkInterfaceIterator {
        val systemInterfaces = Collections.list(NetworkInterface.getNetworkInterfaces()).associateBy { it.name }
        val result = mutableListOf<BoxNetworkInterface>()
        for (network in connectivity.allNetworks) {
            val capabilities = connectivity.getNetworkCapabilities(network) ?: continue
            if (!capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) continue
            val properties = connectivity.getLinkProperties(network) ?: continue
            val name = properties.interfaceName ?: continue
            val system = systemInterfaces[name] ?: continue
            result += BoxNetworkInterface().apply {
                this.name = name
                index = system.index
                mtu = runCatching { system.mtu }.getOrDefault(1500)
                type = when {
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> Libbox.InterfaceTypeWIFI
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> Libbox.InterfaceTypeCellular
                    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> Libbox.InterfaceTypeEthernet
                    else -> Libbox.InterfaceTypeOther
                }
                var interfaceFlags = 0
                if (system.isUp) interfaceFlags = interfaceFlags or OsConstants.IFF_UP or OsConstants.IFF_RUNNING
                if (system.isLoopback) interfaceFlags = interfaceFlags or OsConstants.IFF_LOOPBACK
                if (system.isPointToPoint) interfaceFlags = interfaceFlags or OsConstants.IFF_POINTOPOINT
                if (system.supportsMulticast()) interfaceFlags = interfaceFlags or OsConstants.IFF_MULTICAST
                flags = interfaceFlags
                metered = !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_METERED)
                // netip prefixes cannot carry an IPv6 zone; the interface index
                // already supplies that scope to libbox.
                addresses = Strings(
                    system.interfaceAddresses.map {
                        "${checkNotNull(it.address.hostAddress).substringBefore('%')}/${it.networkPrefixLength}"
                    },
                )
                dnsServer = Strings(properties.dnsServers.mapNotNull { it.hostAddress })
            }
        }
        return Interfaces(result.sortedBy { it.index })
    }

    override fun underNetworkExtension(): Boolean = false
    override fun includeAllNetworks(): Boolean = false
    override fun readWIFIState(): WIFIState? = null
    override fun clearDNSCache() = Unit
    override fun writeLog(message: String) {
        Log.i(TAG, message)
    }
    override fun sendNotification(notification: Notification) {
        Log.i(TAG, "libbox notification: ${notification.title}: ${notification.body}")
    }

    private fun foregroundNotification(text: String): android.app.Notification {
        val displayedProfileId = VpnRuntime.status.value.activeProfileId
            .ifBlank { VpnRuntime.status.value.requestedProfileId }
            .ifBlank { desiredProfileId }
        val title = displayedProfileId.takeIf(String::isNotBlank)
            ?.let { runCatching { ProfileCatalog.get(this).name(it) }.getOrNull() }
            ?.let { "Loom · $it" }
            ?: "Loom VPN"
        val open = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val builder = NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_loom)
            .setContentTitle(title)
            .setContentText(text)
            .setContentIntent(open)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
        if (shouldOfferAppDisconnect(alwaysOnEnabled())) {
            val disconnect = PendingIntent.getService(
                this,
                1,
                Intent(this, LoomVpnService::class.java).setAction(ACTION_DISCONNECT),
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
            builder.addAction(0, "断开", disconnect)
        }
        return builder.build()
    }

    private fun alwaysOnEnabled(): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q && isAlwaysOn

    private fun restoredProfileId(): String? {
        val catalog = ProfileCatalog.get(this)
        val preference = VpnConnectionPreference(this)
        return runCatching { preference.profileId() }.getOrNull()?.takeIf(catalog::contains)
    }

    private fun rejectConnectionStart(startId: Int, detail: String): Int {
        if (boxService != null && runtimeProfileId.isNotBlank()) {
            updateNotification("保持当前连接 · $detail")
            return vpnServiceRestartMode(desiredProfileId.isNotBlank())
        }
        desiredProfileId = ""
        VpnConnectionPreference(this).save(false, "")
        VpnRuntime.update(
            VpnStatus(
                phase = ConnectionPhase.ERROR,
                detail = detail,
                alwaysOn = alwaysOnEnabled(),
            ),
        )
        updateNotification("连接失败 · $detail")
        stopIdleForeground(startId)
        return START_NOT_STICKY
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            getSystemService<NotificationManager>()!!.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "VPN 连接", NotificationManager.IMPORTANCE_LOW),
            )
        }
    }

    private fun updateNotification(text: String) {
        getSystemService<NotificationManager>()!!.notify(NOTIFICATION_ID, foregroundNotification(text))
    }

    private class UnderlyingMonitor(val session: Long) {
        lateinit var callback: ConnectivityManager.NetworkCallback
        var registered = false
        var unregistered = false
        var selected: Network? = null
        var notified = false
        var lastSelection: UnderlyingCandidate? = null
        val snapshots = linkedMapOf<Network, UnderlyingSnapshot>()
        val callbackNetworks = mutableSetOf<Network>()
        val lostNetworks = mutableSetOf<Network>()
    }

    private data class UnderlyingSnapshot(
        var capabilities: NetworkCapabilities? = null,
        var linkProperties: LinkProperties? = null,
    )

    private data class SeededUnderlying(
        val network: Network,
        val capabilities: NetworkCapabilities?,
        val linkProperties: LinkProperties?,
    )

    private data class UnderlyingCandidate(
        val network: Network,
        val name: String,
        val index: Int,
        val metered: Boolean,
        val rank: Int,
    )

    companion object {
        // The same lock covers service start/stop and an authenticated authority write.
        // It is process synchronization, not a persisted runtime or an authorization source.
        private val configurationLifecycle = Mutex()
        @Volatile private var runningService: LoomVpnService? = null

        // A retained service can own a different profile after reauthorization.
        // Bind the read and its publication to this exact running profile and box.
        internal fun selectorBox(profileId: String, profile: ManagedProfile): BoxService? {
            val service = runningService ?: return null
            val owner = service.runtimeOwner(profileId) ?: return null
            return owner.box.takeIf { owner.profile === profile && service.ownsRuntime(owner) }
        }

        internal fun notifyRuntimeChoice(profileId: String): Boolean {
            val service = runningService ?: return false
            if (service.runtimeProfileId != profileId || VpnRuntime.status.value.phase != ConnectionPhase.CONNECTED) return false
            return service.runtimeReportWakeups?.trySend(Unit)?.isSuccess == true
        }

        internal fun requestNativeObservation(profileId: String) {
            val service = runningService ?: return
            if (service.runtimeProfileId == profileId) service.nativeObservationWakeups?.trySend(Unit)
        }

        internal suspend fun runtimeResourcesPending(profileId: String, profile: ManagedProfile) {
            val service = runningService ?: return
            val owner = service.runtimeOwner(profileId)?.takeIf { it.profile === profile } ?: return
            val current = configurationLifecycle.withLock {
                if (!service.ownsRuntime(owner) || service.activeManagedProfile !== profile) false
                else { service.runtimeResourcesReady = false; true }
            }
            if (current) service.scope.launch { service.retryRuntimeResources(profileId) }
        }

        private fun parseRuntimeAuthorization(body: String): RuntimeAuthorizationResult {
            val value = JSONObject(body)
            check(value.keys().asSequence().toSet() == setOf("supported", "permission_current", "resources_ready", "config")) {
                "运行应用返回了未知字段"
            }
            check(listOf("supported", "permission_current", "resources_ready").all { value.get(it) is Boolean }) {
                "运行应用结果不是布尔值"
            }
            check(value.get("config") is String) { "运行应用结果缺少规范配置" }
            return RuntimeAuthorizationResult(
                supported = value.getBoolean("supported"),
                permissionCurrent = value.getBoolean("permission_current"),
                resourcesReady = value.getBoolean("resources_ready"),
                config = value.getString("config"),
            )
        }

        internal suspend fun stopUnverifiablePolicySelection(profileId: String,
            commitIfCurrent: suspend (() -> Unit) -> Boolean) {
            val service = runningService ?: return
            val owner = service.runtimeOwner(profileId) ?: return
            // lifecycle→operation: the caller commits this stop intention while
            // its exact input still owns the call. No selector I/O runs here.
            val committed = configurationLifecycle.withLock {
                if (!service.ownsRuntime(owner)) false else commitIfCurrent {
                    service.desiredProfileId = ""
                    service.runtimePermissionCurrent = false
                    service.runtimeResourcesReady = false
                    // A new connect must replace this failed Box rather than
                    // mistaking its projected STARTING UI for a reusable run.
                    service.activeManagedProfile = null
                    VpnRuntime.transform { it.copy(phase = ConnectionPhase.ERROR, detail = "服务拒绝状态未确认；运行已停止") }
                }
            }
            if (committed) service.scope.launch {
                service.stopTunnel(preserveFailure = true, expectedRuntime = owner)
            }
        }

        internal suspend fun <T> withRuntimeReport(profileId: String, send: suspend (JSONObject, Instant) -> T): T {
            return withRuntimeReportSnapshot(configurationLifecycle, capture = {
                val service = runningService
                val status = VpnRuntime.status.value
                val active = service?.activeManagedProfile?.takeIf {
                    service.runtimeProfileId == profileId && service.boxService != null &&
                        (status.phase == ConnectionPhase.CONNECTED && status.activeProfileId == profileId ||
                            status.phase == ConnectionPhase.STARTING && status.requestedProfileId == profileId)
                }
                val runtime = JSONObject().put("state", "stopped").put("applied_view_digest", "").put("error_code", "")
                val permissionView = runtimeReportPermissionViewDigest(active?.viewDigest, service?.runtimePermissionCurrent == true)
                if (permissionView.isNotEmpty()) runtime.put("permission_view_digest", permissionView)
                val state = runtimeReportState(active != null, status.phase == ConnectionPhase.CONNECTED &&
                    service?.selectedUnderlyingNetwork != null && service.runtimeResourcesReady && permissionView.isNotEmpty(),
                    status.phase == ConnectionPhase.ERROR && status.requestedProfileId == profileId)
                runtime.put("state", state)
                when (state) {
                    "running" -> runtime.put("applied_view_digest", checkNotNull(active).viewDigest)
                    "unknown" -> runtime.put("error_code", "runtime_apply_pending")
                    "error" -> runtime.put("error_code", "runtime_apply_failed")
                }
                runtime to Instant.now()
            }) { snapshot ->
            // The immutable observation keeps its capture time even if its
            // signed report is sent after a stop or another accepted View.
                send(snapshot.first, snapshot.second)
            }
        }

        internal suspend fun acceptConfiguration(profileId: String, persist: (AndroidRuntimeConfig?) -> ManagedProfile): ManagedProfile =
            withContext(NonCancellable) {
                data class AcceptedWork(val service: LoomVpnService?, val profile: ManagedProfile,
                    val owner: RuntimeOwner?, val ready: Boolean, val sameExecution: Boolean, val reconnect: Boolean,
                    val priorResources: Job?)
                val work = configurationLifecycle.withLock {
                    val service = runningService
                    val appliesToRunning = service?.runtimeProfileId == profileId
                    val reconnect = service?.connectionWanted(profileId) == true
                    val previous = service?.runtimeOwner(profileId)?.source
                    val (accepted, cleanup) = acceptAuthorityAndStopRuntime({ persist(previous) }, canRetainExecution = { true }) {
                        if (appliesToRunning) checkNotNull(service).closeResources()
                    }
                    if (accepted.isFailure || cleanup.isFailure) {
                        if (appliesToRunning || reconnect) {
                            checkNotNull(service).desiredProfileId = ""
                            VpnConnectionPreference(service).save(false, profileId)
                            VpnRuntime.update(VpnStatus(phase = ConnectionPhase.ERROR, requestedProfileId = profileId,
                                detail = "认证配置或运行清理未完成；运行已停止请求", alwaysOn = service.alwaysOnEnabled()))
                            EnrollmentManager.get(service).reportRuntimeOutcome(profileId)
                            service.stopForegroundCompat()
                            service.stopSelf()
                        }
                        cleanup.getOrThrow()
                        accepted.getOrThrow()
                    }
                    val profile = accepted.getOrThrow()
                    val owner = service?.runtimeOwner(profileId)
                    val ready = service?.runtimeResourcesReady == true
                    val same = owner != null && profile.executionDigest.isNotEmpty() &&
                        profile.executionDigest == owner.profile.executionDigest && profile.recordID == owner.profile.recordID &&
                        service.runtimePermissionCurrent
                    val priorResources = if (owner != null) service.resourceRetryJob else null
                    if (owner != null) {
                        service.resourceRetryRequest?.cancel()
                        service.resourceRetryJob?.cancel()
                        service.runtimePermissionCurrent = false
                        service.runtimeResourcesReady = false
                    }
                    AcceptedWork(service, profile, owner, ready, same, reconnect, priorResources)
                }
                work.priorResources?.join()
                val service = work.service
                val owner = work.owner
                if (service == null || owner == null) {
                    if (service != null && work.reconnect) service.scope.launch { service.startTunnel(profileId) }
                    return@withContext work.profile
                }
                // The native permission I/O and resource preparation never own
                // the Android lifecycle lock. Stop can close this exact Box.
                val result = runCatching {
                    if (work.sameExecution) RuntimeAuthorizationResult(true, true, work.ready, owner.profile.config)
                    else service.applyRuntimeAuthorization(owner, checkNotNull(work.profile.nativeConfig))
                }.getOrNull() ?: RuntimeAuthorizationResult(false, false, false, "")
                var retained = false
                configurationLifecycle.withLock {
                    if (!service.ownsRuntime(owner)) return@withLock
                    if (!result.retainExecution) {
                        // Only an unconfirmed permission or genuinely unsupported
                        // facility requires the original safe replacement path.
                        VpnRuntime.transform { it.copy(phase = ConnectionPhase.STARTING, detail = "正在安全应用当前认证配置…") }
                        service.closeResources()
                        if (work.reconnect) service.scope.launch { service.startTunnel(profileId) }
                    } else {
                        // Preserve the running profile's object identity for a
                        // same-View frontier update; routing owns that reference.
                        val next = if (work.sameExecution && work.profile.recordID == owner.profile.recordID) owner.profile
                            else work.profile.copy(config = result.config)
                        service.activeManagedProfile = next
                        service.activeSourceConfig = checkNotNull(work.profile.nativeConfig)
                        service.runtimePermissionCurrent = true
                        VpnRuntime.transform { it.copy(viewDigest = next.viewDigest, deviceName = next.deviceName,
                            detail = "权限已确认；正在准备所需路径") }
                        service.runtimeResourcesReady = work.sameExecution && work.ready &&
                            work.profile.recordID == owner.profile.recordID
                        retained = !service.runtimeResourcesReady
                    }
                }
                // Route readback and pool I/O run in the VPN session after
                // returning authority acceptance to the enrollment operation.
                if (retained) service.retryRuntimeResources(profileId, result)
                // Same-View resource retries remain independent of accepting
                // signed authority; no failed resource can roll it back.
                work.profile
            }

        internal suspend fun acceptRangeAuthority(profileId: String, persist: () -> Unit) = withContext(NonCancellable) {
            configurationLifecycle.withLock {
                val service = runningService
                val (accepted, cleanup) = acceptAuthorityAndStopRuntime(persist, canRetainExecution = { false }) {
                    if (service?.runtimeProfileId == profileId) service.closeResources()
                }
                cleanup.getOrThrow()
                accepted.getOrThrow()
                if (service?.connectionWanted(profileId) == true) service.waitForInternetRangeContent(profileId)
            }
        }

        private const val TAG = "LoomVpnService"
        private const val CHANNEL_ID = "loom-vpn"
        private const val NOTIFICATION_ID = 4101
        private const val REPORT_RETRY_MS = 60_000L
        private const val NATIVE_RETRY_MS = 5_000L
        const val ACTION_CONNECT = "io.github.scisaga.loom.action.CONNECT"
        const val ACTION_SYNC_SYSTEM_POLICY = "io.github.scisaga.loom.action.SYNC_SYSTEM_POLICY"
        const val ACTION_DISCONNECT = "io.github.scisaga.loom.action.DISCONNECT"
        const val EXTRA_PROFILE_ID = "io.github.scisaga.loom.extra.PROFILE_ID"
    }
}


internal fun vpnServiceRestartMode(desiredConnected: Boolean): Int =
    if (desiredConnected) android.app.Service.START_STICKY else android.app.Service.START_NOT_STICKY

internal fun shouldOfferAppDisconnect(alwaysOn: Boolean): Boolean = !alwaysOn

internal fun canReuseVpnRuntime(hasBox: Boolean, sameProfile: Boolean, hasManagedProfile: Boolean, phase: ConnectionPhase): Boolean =
    hasBox && sameProfile && hasManagedProfile && phase in setOf(ConnectionPhase.STARTING, ConnectionPhase.CONNECTED)

internal inline fun forEachCaptureRoute(ranges: String, add: (String, Int) -> Unit) {
    if (ranges.isEmpty()) return
    for (cidr in ranges.lineSequence()) {
        val slash = cidr.indexOf('/')
        require(slash > 0) { "缺少 VPN 路由前缀" }
        add(cidr.substring(0, slash), cidr.substring(slash + 1).toInt())
    }
}
