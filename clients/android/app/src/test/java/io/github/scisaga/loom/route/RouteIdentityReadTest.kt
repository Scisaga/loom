package io.github.scisaga.loom.route

import io.github.scisaga.loom.enrollment.ManagedProfileStore
import io.github.scisaga.loom.profiles.ProfileByteStore
import io.github.scisaga.loom.profiles.ProfileStorage
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class RouteIdentityReadTest {
    private val profileId = ProfileStorage.PRIMARY_ID
    private val stateKey = ProfileStorage.state(profileId)

    private class Storage : ProfileByteStore {
        val values = mutableMapOf<String, ByteArray>()
        var stateReads = 0
        var rejectRead = false
        override fun get(key: String): ByteArray? {
            if (key == ProfileStorage.state(ProfileStorage.PRIMARY_ID)) {
                stateReads++
                check(!rejectRead) { "protected read failed" }
            }
            return values[key]?.copyOf()
        }
        override fun put(key: String, value: ByteArray) { values[key] = value.copyOf() }
        override fun remove(key: String) { values.remove(key) }
    }

    private fun store(storage: Storage) = ManagedProfileStore(storage, profileId,
        validate = { check(it.decodeToString().split('|').size == 4) { "damaged identity" } },
        checkAdvance = { _, _ -> },
        authenticatedView = { it.decodeToString().substringBefore('|') },
        project = { null },
    )

    @Test
    fun onePhaseReadsOnceAndEveryNextPhaseReadsActualPreferenceFrontierAndSequence() {
        val storage = Storage()
        val identity = store(storage)
        val initial = "demo-view|1|demo-choice-a|demo-frontier-a".encodeToByteArray()
        storage.put(stateKey, initial)
        assertArrayEquals(initial, currentRouteState(identity, "demo-view"))
        assertEquals(1, storage.stateReads)

        // A formal writer may advance identity while the route request waits.
        // Even the same View must consume that next phase's actual full state.
        val advanced = "demo-view|2|demo-choice-b|demo-frontier-b".encodeToByteArray()
        storage.put(stateKey, advanced)
        val current = currentRouteState(identity, "demo-view")
        assertArrayEquals(advanced, current)
        assertEquals(2, storage.stateReads)
        current!!.fill(0)
        assertArrayEquals(advanced, currentRouteState(identity, "demo-view"))
        assertEquals(3, storage.stateReads)

        storage.put(stateKey, "demo-new-view|3|demo-choice-a|demo-frontier-c".encodeToByteArray())
        assertNull(currentRouteState(identity, "demo-view"))
        assertEquals(4, storage.stateReads)
    }

    @Test
    fun earlierSuccessfulPhaseNeverMasksFailedMissingOrDamagedActualRead() {
        for (problem in listOf("read", "missing", "damaged")) {
            val storage = Storage()
            val identity = store(storage)
            val original = "demo-view|1|demo-choice-a|demo-frontier-a".encodeToByteArray()
            storage.put(stateKey, original)
            assertArrayEquals(original, currentRouteState(identity, "demo-view"))
            when (problem) {
                "read" -> storage.rejectRead = true
                "missing" -> storage.remove(stateKey)
                else -> storage.put(stateKey, "demo-damaged".encodeToByteArray())
            }
            if (problem == "missing") assertNull(currentRouteState(identity, "demo-view"))
            else assertThrows(IllegalStateException::class.java) { currentRouteState(identity, "demo-view") }
            assertEquals(2, storage.stateReads)
            storage.rejectRead = false
            storage.put(stateKey, original)
            assertArrayEquals(original, currentRouteState(identity, "demo-view"))
            assertEquals(3, storage.stateReads)
        }
    }
}
