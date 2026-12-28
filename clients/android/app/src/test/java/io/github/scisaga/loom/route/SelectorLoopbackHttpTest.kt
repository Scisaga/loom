package io.github.scisaga.loom.route

import java.io.BufferedReader
import java.io.ByteArrayOutputStream
import java.io.InputStreamReader
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketAddress
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import java.util.concurrent.CountDownLatch
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class SelectorLoopbackHttpTest {
    @Test
    fun smallSelectorPutWritesHeaderAndBodyTogetherOnReusedSocket() {
        val writes = mutableListOf<Int>()
        val sent = object : ByteArrayOutputStream() {
            override fun write(bytes: ByteArray, offset: Int, length: Int) {
                writes += length
                super.write(bytes, offset, length)
            }
        }
        val replies = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".repeat(3).byteInputStream()
        val socket = object : Socket() {
            override fun connect(endpoint: SocketAddress, timeout: Int) = Unit
            override fun setSoTimeout(timeout: Int) = Unit
            override fun getInputStream() = replies
            override fun getOutputStream() = sent
        }
        socket.use {
            val connection = LoopbackHttpConnection("127.0.0.1", 61800, socket)
            val path = "/proxies/access"
            fun send(method: String, body: ByteArray?) {
                val result = connection.request("demo-secret", method, path, body, SELECTOR_READBACK_LIMIT, true)
                assertEquals(200, result.status)
            }
            send("GET", null)
            for (size in listOf(16, DEFAULT_BUFFER_SIZE + 1)) {
                sent.reset()
                writes.clear()
                val body = """{"name":"demo-${"a".repeat(size)}"}""".encodeToByteArray()
                send("PUT", body)
                val request = sent.toString(StandardCharsets.US_ASCII.name())
                assertTrue(request.startsWith("PUT $path HTTP/1.1\r\n"))
                assertTrue(request.endsWith("Content-Length: ${body.size}\r\n\r\n${body.decodeToString()}"))
                if (body.size <= DEFAULT_BUFFER_SIZE) assertEquals(listOf(sent.size()), writes)
                else assertEquals(listOf(sent.size() - body.size, body.size), writes)
            }
        }
    }

    @Test
    fun selectorOperationReusesOneSocketForFreshReadbacksAndClosesItOnRelease() = runBlocking {
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            server.soTimeout = 3_000
            val stopped = CountDownLatch(1)
            val requests = mutableListOf<Pair<String, String>>()
            val worker = FutureTask {
                server.accept().use { socket ->
                    socket.soTimeout = 3_000
                    val reader = BufferedReader(InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII))
                    requests += readAuthenticatedRequest(reader)
                    val initial = rejectedSnapshot("demo-first")
                    socket.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: ${initial.size}\r\n\r\n".toByteArray())
                    socket.getOutputStream().write(initial)
                    socket.getOutputStream().flush()

                    requests += readAuthenticatedRequest(reader)
                    val next = rejectedSnapshot("demo-next")
                    socket.getOutputStream().write("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".toByteArray())
                    socket.getOutputStream().write("${next.size.toString(16)}\r\n".toByteArray())
                    socket.getOutputStream().write(next)
                    socket.getOutputStream().write("\r\n0\r\n\r\n".toByteArray())
                    socket.getOutputStream().flush()
                    if (reader.readLine() == null) stopped.countDown()
                }
            }.also { task -> thread(isDaemon = true) { task.run() } }
            val client = reusableSelectorClient(server.localPort)
            val scope = AppliedSelector("access", "reject", emptyList(), "")
            try {
                assertEquals(mapOf("access" to "reject"), client.readCurrent(listOf(scope)))
                assertEquals("demo-first", client.readbackRevisions["access"])
                assertEquals(mapOf("access" to "reject"), client.readCurrent(listOf(scope)))
                assertEquals("demo-next", client.readbackRevisions["access"])
                assertEquals(1L, stopped.count)
            } finally {
                client.cancel()
                worker.get(3, TimeUnit.SECONDS)
            }
            assertEquals(listOf("GET /proxies/access HTTP/1.1" to "Authorization: Bearer demo-secret",
                "GET /proxies/access HTTP/1.1" to "Authorization: Bearer demo-secret"), requests)
            assertEquals(0L, stopped.count)
        }
    }

    @Test
    fun twoReadbacksReconnectAfterTheServerRequestsClosure() = runBlocking {
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            server.soTimeout = 3_000
            val opened = AtomicInteger()
            val worker = FutureTask {
                repeat(2) { index ->
                    server.accept().use { socket ->
                        opened.incrementAndGet()
                        socket.soTimeout = 3_000
                        val reader = BufferedReader(InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII))
                        readAuthenticatedRequest(reader)
                        val body = rejectedSnapshot("demo-${index + 1}")
                        socket.getOutputStream().write(
                            "HTTP/1.1 200 OK\r\nContent-Length: ${body.size}\r\nConnection: close\r\n\r\n".toByteArray(),
                        )
                        socket.getOutputStream().write(body)
                        socket.getOutputStream().flush()
                        assertEquals(null, reader.readLine())
                    }
                }
            }.also { task -> thread(isDaemon = true) { task.run() } }
            val client = reusableSelectorClient(server.localPort)
            val scope = AppliedSelector("access", "reject", emptyList(), "")
            try {
                repeat(2) { index ->
                    assertEquals(mapOf("access" to "reject"), client.readCurrent(listOf(scope)))
                    assertEquals("demo-${index + 1}", client.readbackRevisions["access"])
                }
            } finally {
                client.cancel()
                worker.get(3, TimeUnit.SECONDS)
            }
            assertEquals(2, opened.get())
        }
    }

    @Test
    fun cancellationClosesARealBlockedSelectorSocket() = runBlocking {
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            val entered = CountDownLatch(1)
            val closed = CountDownLatch(1)
            val worker = thread(isDaemon = true) {
                server.accept().use { socket ->
                    socket.soTimeout = 10_000
                    val reader = BufferedReader(InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII))
                    while (!reader.readLine().isNullOrEmpty()) { /* bounded test request */ }
                    entered.countDown()
                    if (socket.getInputStream().read() == -1) closed.countDown()
                }
            }
            val request = launch {
                cancellableLoopbackHttpRequest("127.0.0.1", server.localPort, "demo-secret", "GET", "/version", null, 1024)
            }
            withContext(Dispatchers.IO) { assertTrue(entered.await(5, TimeUnit.SECONDS)) }
            withTimeout(1_000) { request.cancelAndJoin() }
            withContext(Dispatchers.IO) { assertTrue("cancel did not close the actual socket", closed.await(1, TimeUnit.SECONDS)) }
            worker.join(1_000)
            assertTrue(!worker.isAlive)
        }
    }

    @Test
    fun totalDeadlineAlsoBoundsAContinuouslyDrippingResponse() = runBlocking {
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            val closed = CountDownLatch(1)
            val worker = thread(isDaemon = true) {
                server.accept().use { socket ->
                    try {
                        val reader = BufferedReader(InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII))
                        while (!reader.readLine().isNullOrEmpty()) { /* request */ }
                        socket.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: 1024\r\n\r\n".toByteArray())
                        repeat(20) {
                            socket.getOutputStream().write('x'.code)
                            socket.getOutputStream().flush()
                            Thread.sleep(500)
                        }
                    } catch (_: IOException) {
                        closed.countDown()
                    }
                }
            }
            withTimeout(5_000) {
                try {
                    cancellableLoopbackHttpRequest("127.0.0.1", server.localPort, "demo-secret", "GET", "/version", null, 1024)
                    throw AssertionError("slow response escaped the total deadline")
                } catch (_: IOException) {
                    // No read remains idle for the socket timeout; only the
                    // complete request's deadline can terminate this response.
                }
            }
            withContext(Dispatchers.IO) { assertTrue(closed.await(2, TimeUnit.SECONDS)) }
            worker.join(1_000)
        }
    }

    @Test
    fun startupRetriesOnlyTransientIoAndNeverASelectionConflict() = runBlocking {
        val attempts = AtomicInteger()
        val response = selectorStartupRead {
            if (attempts.incrementAndGet() == 1) throw IOException("demo listener starting")
            "ready"
        }
        assertEquals("ready", response)
        assertEquals(2, attempts.get())
        attempts.set(0)
        try {
            selectorStartupRead<String> { attempts.incrementAndGet(); throw SelectionSuperseded() }
            throw AssertionError("CAS conflict was retried")
        } catch (_: SelectionSuperseded) {
            assertEquals(1, attempts.get())
        }
    }

    @Test
    fun readsFiftySevenDerivedCandidatesBeyondFourKiB() {
        val candidates = (0 until 57).map { "sha256:" + it.toString(16).padStart(64, '0') }
        val body = """{"type":"Selector","udp":true,"all":[${candidates.joinToString(",") { "\"$it\"" }}],"now":"${candidates.first()}"}""".encodeToByteArray()
        assertTrue(body.size > 4 * 1024)
        val response = exchange(
            "Content-Length: ${body.size}\r\n",
            body,
        )
        assertEquals(200, response.status)
        assertEquals(body.decodeToString(), response.body.decodeToString())
    }

    @Test
    fun rejectsContentLengthBeyondTheReadbackLimit() {
        assertThrows(IllegalStateException::class.java) {
            exchange("Content-Length: ${SELECTOR_READBACK_LIMIT + 1}\r\n", ByteArray(0))
        }
    }

    @Test
    fun rejectsChunkBeyondTheReadbackLimit() {
        assertThrows(IllegalStateException::class.java) {
            exchange(
                "Transfer-Encoding: chunked\r\n",
                "${(SELECTOR_READBACK_LIMIT + 1).toString(16)}\r\n".encodeToByteArray(),
            )
        }
    }

    @Test
    fun rejectsConflictingResponseFraming() {
        assertThrows(IllegalStateException::class.java) {
            exchange("Transfer-Encoding: chunked\r\nContent-Length: 5\r\n", "0\r\n\r\n".toByteArray())
        }
    }

    @Test
    fun rejectsUnframedResponseBeyondTheReadbackLimit() {
        assertThrows(IllegalStateException::class.java) {
            exchange("", ByteArray(SELECTOR_READBACK_LIMIT + 1) { 'x'.code.toByte() })
        }
    }

    @Test
    fun readsAuthenticatedChunkedLoopbackResponse() {
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            server.soTimeout = 3_000
            val authorization = AtomicReference("")
            val worker = thread(isDaemon = true) {
                server.accept().use { socket ->
                    val reader = BufferedReader(InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII))
                    while (true) {
                        val line = reader.readLine()
                        if (line.isNullOrEmpty()) break
                        if (line.startsWith("Authorization:")) authorization.set(line)
                    }
                    socket.getOutputStream().write(
                        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".toByteArray(),
                    )
                    socket.getOutputStream().write("e\r\n{\"now\":\"auto\"}\r\n0\r\n\r\n".toByteArray())
                    socket.getOutputStream().flush()
                }
            }
            val response = loopbackHttpRequest(
                host = "127.0.0.1",
                port = server.localPort,
                secret = "test-secret",
                method = "GET",
                path = "/proxies/test",
                body = null,
                maximum = 4 * 1024,
            )
            worker.join(3_000)
            assertEquals(200, response.status)
            assertEquals("{\"now\":\"auto\"}", response.body.decodeToString())
            assertEquals("Authorization: Bearer test-secret", authorization.get())
        }
    }

    @Test
    fun rejectsAnyNonLoopbackDestination() {
        val error = assertThrows(IllegalArgumentException::class.java) {
            loopbackHttpRequest("192.0.2.1", 61800, "secret", "GET", "/", null, 1024)
        }
        assertTrue(error.message.orEmpty().contains("回环"))
    }

    private fun reusableSelectorClient(port: Int): SelectorClient {
        var previous: LoopbackHttpConnection? = null
        val config = SelectorConfig("""{"experimental":{"clash_api":{"external_controller":"127.0.0.1:61800","secret":"demo-secret"}}}""")
        return SelectorClient(config, reuseConnection = true) { secret, method, path, body, maximum, socket ->
            val connection = previous?.takeIf { it.socket === socket }
                ?: LoopbackHttpConnection("127.0.0.1", port, socket).also { previous = it }
            connection.exchange(secret, method, path, body, maximum, keepAlive = true)
        }
    }

    private fun rejectedSnapshot(revision: String): ByteArray =
        """{"now":"reject","revision":"$revision","policy_id":"","targets":{},"choices":{}}""".encodeToByteArray()

    private fun readAuthenticatedRequest(input: BufferedReader): Pair<String, String> {
        val line = checkNotNull(input.readLine())
        var authorization = ""
        while (true) {
            val header = checkNotNull(input.readLine())
            if (header.isEmpty()) return line to authorization
            if (header.startsWith("Authorization: ")) authorization = header
        }
    }

    private fun exchange(headers: String, body: ByteArray): LoopbackHttpResponse {
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { server ->
            server.soTimeout = 3_000
            val serverFailure = AtomicReference<Throwable?>()
            val worker = thread(isDaemon = true) {
                try {
                    server.accept().use { socket ->
                        val reader = BufferedReader(InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII))
                        while (!reader.readLine().isNullOrEmpty()) { /* consume only the request headers */ }
                        socket.getOutputStream().write(
                            "HTTP/1.1 200 OK\r\n${headers}Connection: close\r\n\r\n".toByteArray(StandardCharsets.US_ASCII),
                        )
                        socket.getOutputStream().write(body)
                        socket.getOutputStream().flush()
                    }
                } catch (error: Throwable) {
                    // A rejected oversized reply may close while the sender is
                    // still draining the last bytes into the loopback socket.
                    if (error !is IOException) serverFailure.set(error)
                }
            }
            try {
                return loopbackHttpRequest(
                    "127.0.0.1", server.localPort, "demo-secret", "GET", "/proxies/demo-service", null,
                    SELECTOR_READBACK_LIMIT,
                )
            } finally {
                worker.join(3_000)
                assertTrue("loopback worker did not finish", !worker.isAlive)
                serverFailure.get()?.let { throw AssertionError("loopback server failed", it) }
            }
        }
    }
}
