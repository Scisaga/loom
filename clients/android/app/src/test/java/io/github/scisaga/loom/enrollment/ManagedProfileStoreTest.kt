package io.github.scisaga.loom.enrollment

import io.github.scisaga.loom.profiles.ProfileByteStore
import io.github.scisaga.loom.profiles.ProfileStorage
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.MessageDigest

class ManagedProfileStoreTest {
    private val profileId = ProfileStorage.PRIMARY_ID
    private val stateKey = ProfileStorage.state(profileId)

    @Test
    fun internetOnlyStartReusesCurrentProjectionButChecksProtectedIdentity() {
        val storage = MemoryStorage()
        storage.put(stateKey, "demo-current".encodeToByteArray())
        var projected = 0
        val store = ManagedProfileStore(storage, profileId, {}, { _, _ -> }, { it.decodeToString() }, {
            projected++
            ManagedProfile("demo-device", "Demo", "demo-current", "[]", "{}", "[]", "demo-current",
                serviceScopes = """["internet:demo-service"]""")
        })
        val current = store.loadCurrent()
        assertEquals(current, store.prepareRuntime { error("unexpected underlay read") })
        assertEquals(1, projected)
        storage.put(stateKey, "demo-changed".encodeToByteArray())
        assertThrows(IllegalStateException::class.java) {
            store.prepareRuntime { error("unexpected underlay read") }
        }
    }

    @Test
    fun websiteOrLocalServiceStartRequiresUnderlayPreparation() {
        for (scope in listOf("local_network:demo-lan", "node:demo-node", "internet:demo-site")) {
            val storage = MemoryStorage()
            storage.put(stateKey, "demo-current".encodeToByteArray())
            val store = ManagedProfileStore(storage, profileId, {}, { _, _ -> }, { "demo-current" }, {
                ManagedProfile("demo-device", "Demo", "demo-current", "[]", "{}", "[]", "demo-current",
                    serviceScopes = """["$scope"]""", hasWebsite = scope.startsWith("internet:"))
            })
            assertThrows(UnsupportedOperationException::class.java) {
                store.prepareRuntime { throw UnsupportedOperationException() }
            }
        }
    }

    @Test
    fun preferenceReuseKeepsActualProtectedReadsAndReturnsIndependentBytes() {
        val storage = MemoryStorage()
        val body = "demo-current-state".encodeToByteArray()
        val expected = "demo-preference".encodeToByteArray()
        var projections = 0
        val handle = ManagedProfileStore(storage, profileId, {}, { _, _ -> }, { "demo-view" }, { null },
            preferenceProjection = { projections++; expected.copyOf() })
        storage.put(stateKey, body)
        repeat(5) {
            val current = checkNotNull(handle.state())
            val preference = handle.preferenceFor(current)
            assertArrayEquals(expected, preference)
            preference.fill(0)
            current.fill(0)
        }
        assertEquals(5, storage.reads[stateKey])
        assertEquals(1, projections)
        assertArrayEquals(expected, handle.preferenceFor(checkNotNull(handle.state())))
    }

    @Test
    fun everyChangedIdentityByteInvalidatesPreferenceEvenIfProjectionIsEqual() {
        val storage = MemoryStorage()
        var projections = 0
        val expected = "demo-same-policy".encodeToByteArray()
        val handle = ManagedProfileStore(storage, profileId, {}, { _, _ -> }, { "demo-view" }, { null },
            preferenceProjection = { projections++; expected.copyOf() })
        for (value in listOf("demo-sequence-one", "demo-sequence-two", "demo-sequence-one")) {
            storage.put(stateKey, value.encodeToByteArray())
            assertArrayEquals(expected, handle.preferenceFor(checkNotNull(handle.state())))
        }
        assertEquals(3, projections)
    }

    @Test
    fun routeReadsBindViewAndPreferenceToOneFreshProtectedRecord() {
        val storage = MemoryStorage()
        var projections = 0
        val handle = ManagedProfileStore(storage, profileId, { check('|' in it.decodeToString()) }, { _, _ -> },
            { it.decodeToString().substringBefore('|') }, { null },
            preferenceProjection = { projections++; it.decodeToString().substringAfter('|').encodeToByteArray() })
        val original = "demo-view|demo-policy".encodeToByteArray()
        storage.put(stateKey, original)
        repeat(2) {
            val (body, preference) = checkNotNull(handle.routeStateWithPreference("demo-view"))
            assertArrayEquals(original, body)
            assertEquals("demo-policy", preference.decodeToString())
            body.fill(0)
            preference.fill(0)
        }
        assertEquals(2, storage.reads[stateKey])
        assertEquals(1, projections)
        storage.put(stateKey, "demo-view|demo-replacement".encodeToByteArray())
        assertEquals("demo-replacement", handle.routeStateWithPreference("demo-view")?.second?.decodeToString())
        storage.put(stateKey, "demo-other|demo-replacement".encodeToByteArray())
        assertNull(handle.routeStateWithPreference("demo-view"))
        assertEquals(2, projections)
        storage.put(stateKey, "demo-damaged".encodeToByteArray())
        assertThrows(IllegalStateException::class.java) { handle.routeStateWithPreference("demo-view") }
        storage.remove(stateKey)
        assertNull(handle.routeStateWithPreference("demo-view"))
    }

    @Test
    fun preferenceProjectionFailuresAndUnmatchedInputsAreNeverCached() {
        val storage = MemoryStorage()
        val valid = "demo-valid-state".encodeToByteArray()
        var projections = 0
        var rejectProjection = true
        val handle = ManagedProfileStore(storage, profileId, {}, { _, _ -> }, { "demo-view" }, { null },
            preferenceProjection = { bytes ->
                projections++
                check(bytes.contentEquals(valid) && !rejectProjection)
                "demo-preference".encodeToByteArray()
            })
        storage.put(stateKey, valid)
        val current = checkNotNull(handle.state())
        repeat(2) { assertThrows(IllegalStateException::class.java) { handle.preferenceFor(current) } }
        assertEquals(2, projections)
        rejectProjection = false
        assertArrayEquals("demo-preference".encodeToByteArray(), handle.preferenceFor(current))
        repeat(2) {
            assertThrows(IllegalStateException::class.java) { handle.preferenceFor("demo-malformed".encodeToByteArray()) }
        }
        assertEquals(5, projections)
        assertArrayEquals("demo-preference".encodeToByteArray(), handle.preferenceFor(current))
        assertEquals(5, projections)
    }

    @Test
    fun earlierSnapshotCannotBorrowOrReplaceCurrentPreferenceProjection() {
        val storage = MemoryStorage()
        var projections = 0
        val handle = ManagedProfileStore(storage, profileId, {}, { _, _ -> }, { "demo-view" }, { null },
            preferenceProjection = { projections++; it.copyOf() })
        storage.put(stateKey, "demo-first-policy".encodeToByteArray())
        val first = checkNotNull(handle.state())
        assertArrayEquals(first, handle.preferenceFor(first))
        storage.put(stateKey, "demo-second-policy".encodeToByteArray())
        val second = checkNotNull(handle.state())
        assertArrayEquals(second, handle.preferenceFor(second))
        assertArrayEquals(first, handle.preferenceFor(first))
        assertArrayEquals(second, handle.preferenceFor(second))
        assertEquals(3, projections)
    }

    @Test
    fun failedProtectedReadRemovalAndRecreationDiscardPreferenceProjection() {
        val storage = MemoryStorage()
        var projections = 0
        val handle = ManagedProfileStore(storage, profileId, {}, { _, _ -> }, { "demo-view" }, { null },
            preferenceProjection = { projections++; "demo-preference".encodeToByteArray() })
        storage.put(stateKey, "demo-state".encodeToByteArray())
        handle.preferenceFor(checkNotNull(handle.state()))
        storage.rejectRead = true
        assertThrows(IllegalStateException::class.java) { handle.state() }
        storage.rejectRead = false
        handle.preferenceFor(checkNotNull(handle.state()))
        assertEquals(2, projections)
        storage.remove(stateKey)
        assertNull(handle.state())
        storage.put(stateKey, "demo-state".encodeToByteArray())
        handle.preferenceFor(checkNotNull(handle.state()))
        assertEquals(3, projections)
    }

    @Test
    fun separateProfileStoresDoNotSharePreferenceProjection() {
        val storage = MemoryStorage()
        var projections = 0
        fun handle(id: String) = ManagedProfileStore(storage, id, {}, { _, _ -> }, { "demo-view" }, { null },
            preferenceProjection = { projections++; "demo-preference".encodeToByteArray() })
        val otherId = "b".repeat(32)
        storage.put(stateKey, "demo-state".encodeToByteArray())
        storage.put(ProfileStorage.state(otherId), "demo-state".encodeToByteArray())
        val first = handle(profileId)
        val second = handle(otherId)
        first.preferenceFor(checkNotNull(first.state()))
        second.preferenceFor(checkNotNull(second.state()))
        assertEquals(2, projections)
    }

    @Test
    fun unchangedReadsReuseProjectionButChangedDamagedAndRemovedBytesDoNot() {
        val storage = MemoryStorage()
        var validations = 0
        var projections = 0
        val handle = ManagedProfileStore(storage, profileId,
            validate = { validations++; check(it.decodeToString() != "demo-damaged") },
            checkAdvance = { _, _ -> }, authenticatedView = { it.decodeToString() },
            project = { bytes -> projections++; ManagedProfile("demo-device", "Demo", bytes.decodeToString(), "[]", "{}", "[]", "demo-record") },
        )
        storage.put(stateKey, "demo-first".encodeToByteArray())
        repeat(5) { handle.state(); handle.acceptedViewDigest(); handle.loadCurrent() }
        assertEquals(1, validations)
        assertEquals(1, projections)
        // Mutation of a returned byte array must not poison the cache key.
        handle.state()!!.fill(0)
        storage.put(stateKey, "demo-second".encodeToByteArray())
        assertEquals("demo-second", handle.loadCurrent()!!.viewDigest)
        assertEquals(2, projections)
        storage.put(stateKey, "demo-damaged".encodeToByteArray())
        repeat(2) { assertThrows(IllegalStateException::class.java) { handle.loadCurrent() } }
        storage.remove(stateKey)
        assertNull(handle.loadCurrent())
        storage.put(stateKey, "demo-second".encodeToByteArray())
        assertEquals("demo-second", handle.loadCurrent()!!.viewDigest)
        assertEquals(3, projections)
    }

    @Test
    fun currentBodyAndDigestShareOneActualReadAndReuseOnlyExactValidatedBytes() {
        val storage = MemoryStorage()
        var validations = 0
        var digests = 0
        val handle = ManagedProfileStore(storage, profileId,
            validate = { validations++; check(it.decodeToString() != "demo-damaged") },
            checkAdvance = { _, _ -> },
            authenticatedView = { digests++; it.decodeToString() },
            project = { null },
        )
        storage.put(stateKey, "demo-first".encodeToByteArray())
        val first = checkNotNull(handle.stateWithAcceptedViewDigest())
        assertArrayEquals("demo-first".encodeToByteArray(), first.first)
        assertEquals("demo-first", first.second)
        assertEquals(1, storage.reads[stateKey])
        first.first.fill(0)
        assertEquals("demo-first", handle.stateWithAcceptedViewDigest()!!.second)
        assertEquals("demo-first", handle.acceptedViewDigest())
        assertEquals(3, storage.reads[stateKey])
        assertEquals(1, validations)
        assertEquals(1, digests)

        storage.put(stateKey, "demo-second".encodeToByteArray())
        val second = checkNotNull(handle.stateWithAcceptedViewDigest())
        assertArrayEquals("demo-second".encodeToByteArray(), second.first)
        assertEquals("demo-second", second.second)
        assertEquals(4, storage.reads[stateKey])
        assertEquals(2, validations)
        assertEquals(2, digests)

        storage.rejectRead = true
        assertThrows(IllegalStateException::class.java) { handle.stateWithAcceptedViewDigest() }
        storage.rejectRead = false
        assertEquals("demo-second", handle.stateWithAcceptedViewDigest()!!.second)
        assertEquals(3, validations)
        assertEquals(3, digests)
        storage.put(stateKey, "demo-damaged".encodeToByteArray())
        assertThrows(IllegalStateException::class.java) { handle.stateWithAcceptedViewDigest() }
        storage.remove(stateKey)
        assertNull(handle.stateWithAcceptedViewDigest())
    }

    @Test
    fun currentCertifiedFileImportKeepsIdentityChoiceAndRetiresSeparatePreference() {
        val storage = MemoryStorage()
        val original = "demo-current-identity".encodeToByteArray()
        val next = "demo-forward-identity".encodeToByteArray()
        val choice = "demo-service-choice".encodeToByteArray()
        storage.put(stateKey, original)
        storage.put(ProfileStorage.routePreference(profileId), choice)
        var checked = false
        val handle = ManagedProfileStore(storage, profileId,
            validate = {}, checkAdvance = { after, before ->
                assertArrayEquals(next, after); assertArrayEquals(original, before); checked = true
            }, authenticatedView = { "demo-digest" },
            project = { bytes -> ManagedProfile("demo-device", "Demo", "demo-digest", "[]", "{}", "[]", bytes.decodeToString()) },
            acceptImportedView = { before, _ -> assertArrayEquals(original, before); next },
        )
        handle.importCertifiedView(byteArrayOf(1))
        assertEquals(true, checked)
        assertArrayEquals(next, handle.state())
        assertNull(storage.get(ProfileStorage.routePreference(profileId)))
        assertArrayEquals(choice, storage.get(evidenceKey(ProfileStorage.policyPreferenceEvidence(profileId), choice)))
        assertNull(storage.get(ProfileStorage.policyIdentityEvidence(profileId)))
        assertNull(storage.get(ProfileStorage.policyPreferenceEvidence(profileId)))
    }

    @Test
    fun explicitTransportImportPreservesEvidenceBeforeReplacingSingleAuthority() {
        val storage = MemoryStorage()
        val original = "demo-signed-historical-state".encodeToByteArray()
        val replacement = "demo-forward-certified-state".encodeToByteArray()
        storage.put(stateKey, original)
        val handle = store(storage, validate = { check(!it.contentEquals(original)) }, replaceTransport = { before, next ->
            check(before.contentEquals(original))
            check(next.contentEquals(replacement))
            next
        })
        assertThrows(IllegalStateException::class.java) { handle.state() }
        storage.dropWrite = true
        assertThrows(IllegalStateException::class.java) { handle.replaceTransport(replacement) }
        assertArrayEquals(original, storage.get(stateKey))
        storage.dropWrite = false
        handle.replaceTransport(replacement)
        assertArrayEquals(original, storage.get(ProfileStorage.transportEvidence(profileId)))
        assertArrayEquals(replacement, store(storage).state())
    }

    @Test
    fun policyImportKeepsOriginalsAndRetriesThroughTheFormalImportEntry() {
        val storage = MemoryStorage()
        val original = "demo-historical-identity".encodeToByteArray()
        val legacy = "demo-old-preference".encodeToByteArray()
        val current = "demo-current-identity-with-choice".encodeToByteArray()
        val preferenceKey = ProfileStorage.routePreference(profileId)
        storage.put(stateKey, original)
        storage.put(preferenceKey, legacy)
        val handle = ManagedProfileStore(storage, profileId,
            validate = { check(!it.contentEquals(original)) }, checkAdvance = { _, _ -> },
            authenticatedView = { "demo-digest" }, project = { bytes -> ManagedProfile("demo-device", "Demo", "demo-digest", "[]", "{}", "[]", bytes.decodeToString()) },
            replacePolicy = { before, _, preference -> assertArrayEquals(original, before); assertArrayEquals(legacy, preference); current },
            acceptImportedView = { before, _ -> before },
        )
        storage.dropKey = stateKey
        assertThrows(IllegalStateException::class.java) { handle.importCertifiedView(byteArrayOf(1)) }
        assertArrayEquals(original, storage.get(stateKey))
        assertArrayEquals(legacy, storage.get(preferenceKey))
        storage.dropKey = null
        handle.importCertifiedView(byteArrayOf(1))
        assertArrayEquals(current, handle.state())
        assertNull(storage.get(preferenceKey))
        val later = "demo-current-identity-with-later-choice".encodeToByteArray()
        storage.put(stateKey, later)
        handle.importCertifiedView(byteArrayOf(1))
        assertArrayEquals(later, handle.state())
        assertArrayEquals(original, storage.get(evidenceKey(ProfileStorage.policyIdentityEvidence(profileId), original)))
        assertArrayEquals(legacy, storage.get(evidenceKey(ProfileStorage.policyPreferenceEvidence(profileId), legacy)))
    }

    @Test
    fun acceptedAuthorityPersistsWithoutNativeRuntimeAndRestartsFromSameBytes() {
        val storage = MemoryStorage()
        val bytes = "demo-authenticated-state-with-new-floor".encodeToByteArray()
        val store = store(storage)

        val accepted = store.acceptCertified(bytes)

        assertEquals("native-runtime-not-started", accepted.config)
        assertArrayEquals(bytes, storage.get(stateKey))
        assertNull(storage.get(ProfileStorage.candidate(profileId)))
        assertEquals(accepted, store(storage).loadCurrent())
        assertArrayEquals(bytes, store(storage).state())
    }

    @Test
    fun rejectedAuthenticationAndFailedWritePreservePreviousAuthority() {
        val storage = MemoryStorage()
        val before = "demo-accepted-floor".encodeToByteArray()
        store(storage).acceptCertified(before)
        val next = "demo-new-floor".encodeToByteArray()
        val rejecting = store(storage, validate = { if (it.contentEquals(next)) error("authentication rejected") })
        assertThrows(IllegalStateException::class.java) { rejecting.acceptCertified(next) }
        assertArrayEquals(before, storage.get(stateKey))

        storage.rejectWrite = true
        assertThrows(IllegalStateException::class.java) { store(storage).acceptCertified(next) }
        assertArrayEquals(before, storage.get(stateKey))
        assertEquals(before.decodeToString(), store(storage).loadCurrent()!!.recordID)
    }

    @Test
    fun missingLkgAndReadbackMismatchCannotReturnAcceptedProfile() {
        val storage = MemoryStorage()
        val incomplete = ManagedProfileStore(storage, profileId, {}, { _, _ -> }, { "" }, { null })
        assertThrows(IllegalStateException::class.java) { incomplete.acceptCertified(byteArrayOf(1)) }
        assertNull(storage.get(stateKey))

        storage.dropWrite = true
        assertThrows(IllegalStateException::class.java) {
            store(storage).acceptCertified("demo-new-state".encodeToByteArray())
        }
        assertNull(storage.get(stateKey))
    }

    @Test
    fun priorPendingCandidateIsPreservedAndNeverUsedAsAuthorityOrFallback() {
        val storage = MemoryStorage()
        val current = "demo-current".encodeToByteArray()
        val pending = "demo-pending-higher-floor".encodeToByteArray()
        storage.put(stateKey, current)
        storage.put(ProfileStorage.candidate(profileId), pending)

        assertThrows(IllegalStateException::class.java) { store(storage).loadCurrent() }
        assertThrows(IllegalStateException::class.java) { store(storage).acceptCertified(current) }
        assertArrayEquals(current, storage.get(stateKey))
        assertArrayEquals(pending, storage.get(ProfileStorage.candidate(profileId)))
    }

    @Test
    fun staleHandleCannotOverwriteReservedReportSequence() {
        val storage = MemoryStorage()
        val checkAdvance: (ByteArray, ByteArray) -> Unit = { next, previous ->
            check(next.decodeToString().toInt() >= previous.decodeToString().toInt()) { "sequence rollback" }
        }
        val first = store(storage, checkAdvance = checkAdvance)
        val stale = store(storage, checkAdvance = checkAdvance)
        first.acceptCertified("1".encodeToByteArray())
        val before = stale.state()!!
        val reserved = first.reserveReportSequence()
        assertThrows(IllegalStateException::class.java) { stale.saveState(before) }
        assertArrayEquals(reserved, store(storage).state())
    }

    @Test
    fun reportReservationReadsActualIdentityAndCommitsAgainstThatSameLockedValue() {
        val storage = MemoryStorage()
        val handle = store(storage, checkAdvance = { _, _ ->
            error("A report sequence reservation must not repeat the member transition review")
        })
        storage.put(stateKey, "1".encodeToByteArray())
        handle.state()
        // Another handle has advanced since this handle last read the record.
        storage.put(stateKey, "7".encodeToByteArray())
        val before = storage.reads[stateKey]!!
        assertArrayEquals("8".encodeToByteArray(), handle.reserveReportSequence())
        // The actual input and the protected write readback are both required.
        assertEquals(2, storage.reads[stateKey]!! - before)
        assertArrayEquals("8".encodeToByteArray(), store(storage).state())
    }

    @Test
    fun reportReservationRetainsOnlyStateProjectionsAfterDurableReadback() {
        val storage = MemoryStorage()
        storage.put(stateKey, "1".encodeToByteArray())
        var digests = 0
        var preferences = 0
        var profiles = 0
        val handle = ManagedProfileStore(
            storage, profileId, {}, { _, _ -> },
            authenticatedView = { digests++; "demo-view" },
            project = { profiles++; null },
            advanceReportSequence = { (it.decodeToString().toInt() + 1).toString().encodeToByteArray() },
            preferenceProjection = { preferences++; "demo-preference".encodeToByteArray() },
        )
        fun read() {
            val (state, digest) = checkNotNull(handle.stateWithAcceptedViewDigest())
            assertEquals("demo-view", digest)
            assertEquals("demo-preference", handle.preferenceFor(state).decodeToString())
            handle.loadCurrent()
        }
        read()
        assertArrayEquals("2".encodeToByteArray(), handle.reserveReportSequence())
        read()
        assertEquals(1, digests)
        assertEquals(1, preferences)
        assertEquals(2, profiles)

        storage.dropWrite = true
        assertThrows(IllegalStateException::class.java) { handle.reserveReportSequence() }
        read()
        assertEquals(2, digests)
        assertEquals(2, preferences)
        assertEquals(3, profiles)
    }

    @Test
    fun reportReservationCannotReturnOnFailedReadOrFailedDurableWrite() {
        val storage = MemoryStorage()
        val handle = store(storage)
        storage.put(stateKey, "3".encodeToByteArray())
        handle.state()
        storage.rejectRead = true
        assertThrows(IllegalStateException::class.java) { handle.reserveReportSequence() }
        storage.rejectRead = false
        assertArrayEquals("3".encodeToByteArray(), handle.state())
        storage.dropWrite = true
        assertThrows(IllegalStateException::class.java) { handle.reserveReportSequence() }
        assertArrayEquals("3".encodeToByteArray(), handle.state())
        storage.dropWrite = false
        assertArrayEquals("4".encodeToByteArray(), handle.reserveReportSequence())
        assertArrayEquals("4".encodeToByteArray(), store(storage).state())
    }

    @Test
    fun commitComparesActualAtomicReadbackAndClearsItWithoutAnotherRead() {
        val storage = MemoryStorage()
        storage.put(stateKey, "3".encodeToByteArray())
        var readback: ByteArray? = null
        var corruptReadback = false
        val atomic = object : ProfileByteStore by storage {
            override fun putAndReadBack(key: String, value: ByteArray): ByteArray {
                storage.put(key, value)
                val actual = checkNotNull(storage.get(key))
                if (corruptReadback) actual.fill(0)
                readback = actual
                return actual
            }
        }
        val handle = store(atomic)
        assertArrayEquals("4".encodeToByteArray(), handle.reserveReportSequence())
        assertEquals(2, storage.reads[stateKey])
        assertArrayEquals(byteArrayOf(0), readback)
        corruptReadback = true
        assertThrows(IllegalStateException::class.java) { handle.reserveReportSequence() }
        assertEquals(4, storage.reads[stateKey])
        assertArrayEquals(byteArrayOf(0), readback)
        // The consumed number is still durable; a failed acceptance cannot
        // return a number for signing or reuse it on the next attempt.
        corruptReadback = false
        assertArrayEquals("6".encodeToByteArray(), handle.reserveReportSequence())
    }

    @Test
    fun removingAccessPersistsRevocationEvenWithoutRuntimeProjection() {
        val storage = MemoryStorage()
        val before = "demo-access".encodeToByteArray()
        store(storage).acceptCertified(before)
        val revoked = "demo-no-access".encodeToByteArray()
        val unexecutable = ManagedProfileStore(storage, profileId, {}, { _, _ -> }, { "demo-revoked" }, project = {
            error("access runtime is unavailable")
        })
        assertThrows(IllegalStateException::class.java) { unexecutable.acceptCertified(revoked) }
        assertArrayEquals(revoked, unexecutable.state())
        assertEquals("demo-revoked", unexecutable.acceptedViewDigest())
        assertThrows(IllegalStateException::class.java) { unexecutable.clearUncompletedIdentity() }
    }

    @Test
    fun resolverPreparationFailureKeepsAcceptedIdentityForSameProfileRepair() {
        val storage = MemoryStorage()
        val accepted = "demo-accepted-identity-without-resolver".encodeToByteArray()
        val repaired = "demo-same-identity-with-encrypted-resolver".encodeToByteArray()
        val handle = ManagedProfileStore(storage, profileId, {}, { _, _ -> }, { "demo-digest" }, project = { bytes ->
            check(!bytes.contentEquals(accepted)) { "resource hostname requires authenticated DNS" }
            ManagedProfile("demo-device", "Demo", "demo-digest", "[]", "{}", "[]", "demo-record")
        })
        assertThrows(IllegalStateException::class.java) { handle.acceptCertified(accepted) }
        assertArrayEquals(accepted, handle.state())
        assertThrows(IllegalStateException::class.java) { handle.clearUncompletedIdentity() }
        handle.acceptCertified(repaired)
        assertArrayEquals(repaired, handle.state())
        assertEquals("demo-device", handle.loadCurrent()!!.nodeID)
    }

    private fun store(
        storage: ProfileByteStore,
        validate: (ByteArray) -> Unit = {},
        checkAdvance: (ByteArray, ByteArray) -> Unit = { _, _ -> },
        replaceTransport: (ByteArray, ByteArray) -> ByteArray = { _, _ -> error("not an explicit migration") },
    ) =
        ManagedProfileStore(storage, profileId, validate, checkAdvance, { "demo-digest" }, project = { bytes ->
            ManagedProfile(
                "demo-device", "Demo", "demo-digest", "[]",
                "native-runtime-not-started", "[]", bytes.decodeToString(),
            )
        }, replaceTransport = replaceTransport,
            advanceReportSequence = { (it.decodeToString().toInt() + 1).toString().encodeToByteArray() })

    private fun evidenceKey(prefix: String, original: ByteArray): String {
        val hash = MessageDigest.getInstance("SHA-256")
        hash.update(prefix.encodeToByteArray())
        hash.update(0.toByte())
        return hash.digest(original).joinToString("") { "%02x".format(it) }
    }

    private class MemoryStorage : ProfileByteStore {
        private val records = mutableMapOf<String, ByteArray>()
        val reads = mutableMapOf<String, Int>()
        var rejectRead = false
        var rejectWrite = false
        var dropWrite = false
        var dropKey: String? = null
        override fun get(key: String): ByteArray? {
            reads[key] = (reads[key] ?: 0) + 1
            check(!rejectRead) { "protected read failed" }
            return records[key]?.copyOf()
        }
        override fun put(key: String, value: ByteArray) {
            check(!rejectWrite) { "atomic write failed" }
            if (!dropWrite && key != dropKey) records[key] = value.copyOf()
        }
        override fun remove(key: String) { records.remove(key) }
    }
}
