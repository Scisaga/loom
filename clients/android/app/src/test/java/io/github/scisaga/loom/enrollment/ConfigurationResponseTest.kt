package io.github.scisaga.loom.enrollment

import io.github.scisaga.loom.profiles.ProfileByteStore
import io.github.scisaga.loom.profiles.ProfileStorage
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test

class ConfigurationResponseTest {
    private val profile = ProfileStorage.PRIMARY_ID
    private val key = ProfileStorage.state(profile)

    private class Storage : ProfileByteStore {
        val values = mutableMapOf<String, ByteArray>()
        val reads = mutableMapOf<String, Int>()
        var writes = 0
        var rejectRead = false
        override fun get(key: String): ByteArray? {
            reads[key] = (reads[key] ?: 0) + 1
            check(!rejectRead) { "protected read failed" }
            return values[key]?.copyOf()
        }
        override fun put(key: String, value: ByteArray) { values[key] = value.copyOf(); writes++ }
        override fun remove(key: String) { values.remove(key) }
    }

    private fun store(storage: Storage) = ManagedProfileStore(storage, profile,
        validate = { check(it.decodeToString().split('|').size == 3) { "damaged identity" } },
        checkAdvance = { next, previous ->
            check(next.decodeToString().split('|')[1].toInt() >= previous.decodeToString().split('|')[1].toInt())
        },
        authenticatedView = { it.decodeToString().substringBefore('|') },
        project = { null },
    )

    @Test
    fun nullAndEmptyConfirmationsReadActualProgressWithoutWritingIt() = runBlocking {
        for (confirmation in listOf(null, byteArrayOf())) {
            val storage = Storage()
            val handle = store(storage)
            storage.put(key, "demo-view|1|demo-proof-a".encodeToByteArray())
            handle.state() // Prime this handle before the request waits.
            val advanced = "demo-view|2|demo-proof-b".encodeToByteArray()
            storage.put(key, advanced) // Another formal writer advances sequence/proof.
            storage.writes = 0
            val readsBefore = storage.reads[key] ?: 0
            var confirmed = false
            consumeConfigurationResponse(handle, "demo-view", confirmation,
                unchanged = { current -> assertArrayEquals(advanced, current); confirmed = true },
                changed = { _, _ -> error("confirmation attempted configuration acceptance") },
            )
            assertEquals(true, confirmed)
            assertEquals(readsBefore + 1, storage.reads[key])
            assertEquals(0, storage.writes)
            assertArrayEquals(advanced, store(storage).state())
        }
    }

    @Test
    fun confirmationNeverHidesReadFailureMissingOrDamagedActualIdentity() {
        for (problem in listOf("read", "missing", "damaged")) {
            val storage = Storage()
            val handle = store(storage)
            storage.put(key, "demo-view|1|demo-proof".encodeToByteArray())
            handle.state()
            when (problem) {
                "read" -> storage.rejectRead = true
                "missing" -> storage.remove(key)
                else -> storage.put(key, "demo-damaged".encodeToByteArray())
            }
            storage.writes = 0
            assertThrows(IllegalStateException::class.java) {
                runBlocking {
                    consumeConfigurationResponse(handle, "demo-view", null,
                        unchanged = { error("failed read became a confirmation") },
                        changed = { _, _ -> error("failed read attempted acceptance") },
                    )
                }
            }
            assertEquals(0, storage.writes)
        }
    }

    @Test
    fun completeResponseUsesTheLatestActualSequenceAndReplacedViewIsNotOverwritten() = runBlocking {
        val storage = Storage()
        val handle = store(storage)
        storage.put(key, "demo-view|1|demo-proof-a".encodeToByteArray())
        handle.state()
        val latest = "demo-view|2|demo-proof-a".encodeToByteArray()
        storage.put(key, latest)
        val envelope = "demo-new-certified-envelope".encodeToByteArray()
        consumeConfigurationResponse(handle, "demo-view", envelope,
            unchanged = { error("new envelope became a short confirmation") },
            changed = { current, received ->
                assertArrayEquals(latest, current)
                assertArrayEquals(envelope, received)
                handle.saveState("demo-view|2|demo-proof-b".encodeToByteArray())
            },
        )
        assertArrayEquals("demo-view|2|demo-proof-b".encodeToByteArray(), store(storage).state())
        val replacement = "demo-new-view|3|demo-proof-c".encodeToByteArray()
        storage.put(key, replacement)
        storage.writes = 0
        consumeConfigurationResponse(handle, "demo-view", envelope,
            unchanged = { error("old request claimed the replacement") },
            changed = { _, _ -> error("old request overwrote a replacement") },
        )
        assertEquals(0, storage.writes)
        assertArrayEquals(replacement, store(storage).state())
    }
}
