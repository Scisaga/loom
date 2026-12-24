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
        var observations = 0
        var keyGeneration = 1
        override fun readForWait(key: String, observe: (() -> Boolean) -> Unit): ByteArray? {
            val bytes = get(key) ?: return null
            val snapshot = bytes.copyOf()
            val generation = keyGeneration
            observe {
                observations++
                check(!rejectRead) { "protected read failed" }
                generation == keyGeneration && snapshot.contentEquals(values[key])
            }
            return bytes
        }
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
    fun unchangedWaitOwnsOnlyItsInitialObservation() {
        val storage = Storage()
        val handle = store(storage)
        storage.put(key, "demo-view|1|demo-proof-a".encodeToByteArray())
        lateinit var same: () -> Boolean
        val start = checkNotNull(handle.stateWithAcceptedViewDigest { same = it })
        repeat(5) { check(same()) }
        assertEquals(1, storage.reads[key])
        assertEquals(5, storage.observations)
        assertEquals(1, storage.writes)
        assertEquals("demo-view", start.second)

        // A same-length change without a local notification must be seen,
        // even when neither the View nor the sequence changed.
        storage.put(key, "demo-view|1|demo-proof-b".encodeToByteArray())
        check(!same())
        handle.stateWithAcceptedViewDigest { same = it }
        check(same())
        storage.keyGeneration++
        check(!same())
        handle.stateWithAcceptedViewDigest { same = it }
        storage.remove(key)
        check(!same())
        assertThrows(IllegalStateException::class.java) {
            runBlocking {
                consumeConfigurationResponse(handle, start.second, null, {}, { _, _ -> error("unexpected") })
            }
        }
    }

    @Test
    fun failedOrSupersededReadEndsTheOriginalWait() {
        val storage = Storage()
        val handle = store(storage)
        val original = "demo-view|1|demo-proof-a".encodeToByteArray()
        storage.put(key, original)
        lateinit var same: () -> Boolean
        handle.stateWithAcceptedViewDigest { same = it }
        storage.rejectRead = true
        assertThrows(IllegalStateException::class.java) { same() }
        storage.rejectRead = false
        check(!same())
        handle.stateWithAcceptedViewDigest { same = it }
        storage.put(key, "demo-view|2|demo-proof-b".encodeToByteArray())
        handle.state()
        storage.put(key, original)
        check(!same())
        for (other in listOf(ProfileStorage.candidate(profile), ProfileStorage.routePreference(profile))) {
            handle.stateWithAcceptedViewDigest { same = it }
            storage.put(other, byteArrayOf(1))
            assertThrows(IllegalStateException::class.java) { same() }
            storage.remove(other)
            check(!same())
        }
    }

    @Test
    fun sequenceChangeHandsTheOnlyFreshReadToTheNextWait() = runBlocking {
        val storage = Storage()
        val handle = store(storage)
        storage.put(key, "demo-view|1|demo-proof-a".encodeToByteArray())
        lateinit var same: () -> Boolean
        handle.stateWithAcceptedViewDigest { same = it }
        val advanced = "demo-view|2|demo-proof-b".encodeToByteArray()
        storage.put(key, advanced)
        check(!same())
        val next = checkNotNull(consumeConfigurationResponse(handle, "demo-view", null,
            unchanged = {}, changed = { _, _ -> error("unexpected") }, observe = { same = it },
        ))
        check(same())
        assertArrayEquals(advanced, next.first)
        assertEquals(2, storage.reads[key])
        check(consumeConfigurationResponse(handle, "demo-view", byteArrayOf(1),
            unchanged = { error("unexpected") }, changed = { current, _ -> assertArrayEquals(advanced, current) },
            observe = { error("a new envelope must not arm a continuation") },
        ) == null)
        assertEquals(3, storage.reads[key])
    }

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
            val next = consumeConfigurationResponse(handle, "demo-view", confirmation,
                unchanged = { current -> assertArrayEquals(advanced, current); confirmed = true },
                changed = { _, _ -> error("confirmation attempted configuration acceptance") },
            )
            assertArrayEquals(advanced, checkNotNull(next).first)
            assertEquals("demo-view", next.second)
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

    @Test
    fun continuousWaitReadsEachBoundaryOnceAndBreaksOnChange() = runBlocking {
        val storage = Storage()
        val handle = store(storage)
        fun update(view: String, sequence: Int) {
            storage.put(key, "$view|$sequence|demo-proof-$sequence".encodeToByteArray())
        }
        update("demo-view", 1)
        var input = checkNotNull(handle.stateWithAcceptedViewDigest())
        repeat(5) { index ->
            update("demo-view", index + 2)
            input = checkNotNull(consumeConfigurationResponse(handle, input.second, null,
                unchanged = {}, changed = { _, _ -> error("unexpected full response") },
            ))
            assertArrayEquals(storage.values.getValue(key), input.first)
        }
        assertEquals(6, storage.reads[key])
        var accepted = false
        check(consumeConfigurationResponse(handle, input.second, byteArrayOf(1),
            unchanged = { error("full response") }, changed = { _, _ -> accepted = true },
        ) == null)
        check(accepted)
        update("demo-replaced", 7)
        check(consumeConfigurationResponse(handle, input.second, null,
            unchanged = { error("stale confirmation") }, changed = { _, _ -> error("changed view") },
        ) == null)
    }
}
