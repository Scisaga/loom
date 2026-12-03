package io.github.scisaga.loom.enrollment

import android.util.Base64
import androidx.test.platform.app.InstrumentationRegistry
import io.github.scisaga.loom.profiles.ProfileCatalog
import java.net.InetAddress
import java.net.ServerSocket
import java.net.SocketException
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class EnrollmentRetryInstrumentedTest {
    @Test
    fun unreachableIssuerStopsAutomaticAttemptsAndManualRetryKeepsIdentity() = runBlocking {
        val context = InstrumentationRegistry.getInstrumentation().targetContext
        val catalog = ProfileCatalog.get(context)
        val originalProfile = catalog.state.value.viewedProfileId
        val originalCatalog = catalog.state.value
        val enrollment = EnrollmentManager.get(context)
        val connections = AtomicInteger()
        val rejected = runCatching { enrollment.addInvite("demo-invalid-invitation") }
        assertNotNull(rejected.exceptionOrNull())
        assertEquals(originalCatalog, catalog.state.value)
        var createdId: String? = null
        try {
            val issuer = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
            val receiver = thread(name = "demo-enrollment-issuer", isDaemon = true) {
                try {
                    while (true) issuer.accept().use { connections.incrementAndGet() }
                } catch (error: SocketException) {
                    if (!issuer.isClosed) throw error
                }
            }
            try {
                val profile = enrollment.addInvite(unavailableInvite(issuer.localPort))
                createdId = profile.id
                assertEquals(profile, catalog.state.value.viewed)
                val status = enrollment.status(profile.id)
                val store = ManagedProfileStore.get(context, profile.id)
                val original = checkNotNull(store.state())
                withTimeout(15_000) { status.first { it.phase == EnrollmentPhase.WAITING } }
                val failed = withTimeout(15_000) { status.first { it.phase == EnrollmentPhase.ERROR } }
                assertTrue(failed.canAbandonPending)
                assertEquals(2, connections.get())
                assertTrue(checkNotNull(store.state()).contentEquals(original))

                enrollment.retry(profile.id)
                withTimeout(15_000) { status.first { it.phase == EnrollmentPhase.WAITING } }
                withTimeout(15_000) { status.first { it.phase == EnrollmentPhase.ERROR } }
                assertEquals(4, connections.get())
                assertTrue(checkNotNull(store.state()).contentEquals(original))
            } finally {
                issuer.close()
                receiver.join(2_000)
            }
        } finally {
            createdId?.let {
                enrollment.removeProfile(it)
                catalog.removeIndex(it)
            }
            if (originalProfile.isNotEmpty()) catalog.view(originalProfile)
        }
    }

    private fun unavailableInvite(port: Int): String {
        val digest = "sha256:" + "a".repeat(64)
        val capability = "A".repeat(43)
        val body = """{"capability":"$capability","endpoint":{"certificate_digest":"$digest","host":"127.0.0.1","port":$port,"server_name":"127.0.0.1","spki_sha256":"$digest"},"genesis_digest":"$digest","medium":"qr","schema":3,"transaction_id":"demo-unreachable-issuer"}"""
        return "loom://enroll#" + Base64.encodeToString(body.encodeToByteArray(), Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING)
    }
}
