package io.github.scisaga.loom.security

import java.io.InputStream
import java.io.OutputStream
import java.security.Key
import java.security.KeyStore
import java.security.KeyStoreSpi
import java.security.Provider
import java.security.UnrecoverableKeyException
import java.security.cert.Certificate
import java.util.Date
import java.util.Enumeration
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertSame
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class EncryptedStoreKeyTest {
    @Test
    fun reusedNameGrammarStillRequiresTheCompleteBoundedCanonicalName() {
        val field = EncryptedStore::class.java.getDeclaredField("protectedNamePattern").apply { isAccessible = true }
        val pattern = field.get(null) as Regex
        for (name in listOf("a", "0", "demo-protected.data", "a..-", "a".repeat(64))) {
            assertTrue(name, name.matches(pattern))
        }
        for (name in listOf("", ".", "..", "-demo", "Demo", "a/b", "a\\b", "a b", "a\n", "a\u0000", "ａ", "a".repeat(65))) {
            assertFalse(name, name.matches(pattern))
        }
        assertSame(pattern, field.get(null))
    }

    @Test
    fun eachReadReturnsTheActualExistingKeyWithoutAnAliasQueryOrCache() {
        val first = SecretKeySpec(ByteArray(16) { it.toByte() }, "AES")
        val second = SecretKeySpec(ByteArray(16) { (it + 1).toByte() }, "AES")
        val lookup = ReadOnlyLookup(first)
        val store = LookupStore(lookup)
        assertSame(first, EncryptedStore.requireExistingEncryptionKey(store))
        lookup.current = second
        assertSame(second, EncryptedStore.requireExistingEncryptionKey(store))
        assertEquals(listOf("loom-private-storage-v1", "loom-private-storage-v1"), lookup.aliasesRead)
    }

    @Test
    fun writingWithAnExistingKeyDoesNotQueryAliasOrGenerateAReplacement() {
        val first = SecretKeySpec(ByteArray(16) { it.toByte() }, "AES")
        val second = SecretKeySpec(ByteArray(16) { (it + 1).toByte() }, "AES")
        val lookup = ReadOnlyLookup(first)
        val store = LookupStore(lookup)
        val create = { throw AssertionError("existing key was replaced") }
        assertSame(first, EncryptedStore.existingOrCreateEncryptionKey(store, create))
        lookup.current = second
        assertSame(second, EncryptedStore.existingOrCreateEncryptionKey(store, create))
        assertEquals(2, lookup.aliasesRead.size)
    }

    @Test
    fun occupiedAliasOrInvalidKeyCannotReachGeneration() {
        for (occupied in listOf(false, true)) {
            val lookup = ReadOnlyLookup(null).apply { aliasExists = occupied }
            var creates = 0
            val generated = SecretKeySpec(ByteArray(16), "AES")
            val operation = { EncryptedStore.existingOrCreateEncryptionKey(LookupStore(lookup)) { creates++; generated } }
            if (occupied) {
                assertThrows(IllegalStateException::class.java) { operation() }
                assertEquals(0, creates)
            } else {
                assertSame(generated, operation())
                assertEquals(1, creates)
            }
        }
        val wrong = object : Key {
            override fun getAlgorithm() = "demo-wrong-key"
            override fun getFormat() = "RAW"
            override fun getEncoded() = byteArrayOf(1)
        }
        val lookup = ReadOnlyLookup(wrong)
        assertThrows(IllegalStateException::class.java) {
            EncryptedStore.existingOrCreateEncryptionKey(LookupStore(lookup)) { error("must not generate") }
        }
        lookup.fail = true
        assertThrows(UnrecoverableKeyException::class.java) {
            EncryptedStore.existingOrCreateEncryptionKey(LookupStore(lookup)) { error("must not generate") }
        }
    }

    @Test
    fun missingOrWrongTypeKeyFailsWithoutCreatingOrReplacingAnything() {
        val wrong = object : Key {
            override fun getAlgorithm() = "demo-wrong-key"
            override fun getFormat() = "RAW"
            override fun getEncoded() = byteArrayOf(1, 2, 3)
        }
        for (key in listOf(null, wrong)) {
            val lookup = ReadOnlyLookup(key)
            assertThrows(IllegalStateException::class.java) {
                EncryptedStore.requireExistingEncryptionKey(LookupStore(lookup))
            }
            assertSame(key, lookup.current)
            assertEquals(listOf("loom-private-storage-v1"), lookup.aliasesRead)
        }
    }

    @Test
    fun keyReadFailurePropagatesWithoutAReplacementLookupOrGeneration() {
        val lookup = ReadOnlyLookup(null).apply { fail = true }
        assertThrows(UnrecoverableKeyException::class.java) {
            EncryptedStore.requireExistingEncryptionKey(LookupStore(lookup))
        }
        assertEquals(listOf("loom-private-storage-v1"), lookup.aliasesRead)
    }

    private class LookupStore(lookup: ReadOnlyLookup) : KeyStore(
        lookup,
        object : Provider("demo-read-only-store", 1.0, "Controlled key lookup") {},
        "demo-read-only-store",
    ) {
        init { load(null, null) }
    }

    private class ReadOnlyLookup(var current: Key?) : KeyStoreSpi() {
        val aliasesRead = mutableListOf<String?>()
        var fail = false
        var aliasExists: Boolean? = null
        override fun engineGetKey(alias: String?, password: CharArray?): Key? {
            aliasesRead += alias
            check(password == null)
            if (fail) throw UnrecoverableKeyException("demo lookup failed")
            return current
        }

        override fun engineLoad(stream: InputStream?, password: CharArray?) = Unit
        private fun unexpected(): Nothing = throw AssertionError("Read-only key lookup performed another store operation")
        override fun engineContainsAlias(alias: String?): Boolean = aliasExists ?: unexpected()
        override fun engineSetKeyEntry(alias: String?, key: Key?, password: CharArray?, chain: Array<out Certificate>?) = unexpected()
        override fun engineSetKeyEntry(alias: String?, key: ByteArray?, chain: Array<out Certificate>?) = unexpected()
        override fun engineSetCertificateEntry(alias: String?, cert: Certificate?) = unexpected()
        override fun engineDeleteEntry(alias: String?) = unexpected()
        override fun engineGetCertificateChain(alias: String?): Array<Certificate>? = unexpected()
        override fun engineGetCertificate(alias: String?): Certificate? = unexpected()
        override fun engineGetCreationDate(alias: String?): Date? = unexpected()
        override fun engineAliases(): Enumeration<String> = unexpected()
        override fun engineSize(): Int = unexpected()
        override fun engineIsKeyEntry(alias: String?): Boolean = unexpected()
        override fun engineIsCertificateEntry(alias: String?): Boolean = unexpected()
        override fun engineGetCertificateAlias(cert: Certificate?): String? = unexpected()
        override fun engineStore(stream: OutputStream?, password: CharArray?) = unexpected()
    }
}
