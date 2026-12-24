package io.github.scisaga.loom.security

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class EncryptedWaitReadInstrumentedTest {
    @Test
    fun observingAnUnchangedRecordCannotSupplyDataOrHideReplacement() {
        val store = EncryptedStore(InstrumentationRegistry.getInstrumentation().targetContext)
        val name = "demo-configuration-wait"
        val path = store.fileForTest(name)
        check(!path.exists())
        try {
            val expected = "demo-identity".encodeToByteArray()
            store.put(name, expected)
            lateinit var same: () -> Boolean
            val value = store.read(name) { same = it }
            assertArrayEquals(expected, value)
            repeat(3) { check(same()) }
            // A fresh authenticated write of even the same value replaces
            // the observed encrypted record and requires a fresh read.
            store.put(name, expected)
            check(!same())
            assertArrayEquals(expected, store.read(name) { same = it })
            check(same())
            val damaged = path.readBytes()
            damaged[damaged.lastIndex] = (damaged.last().toInt() xor 1).toByte()
            path.writeBytes(damaged)
            check(!same())
            check(runCatching { store.get(name) }.isFailure)
            var captured = false
            check(runCatching { store.read(name) { captured = true } }.isFailure)
            check(!captured)
            store.remove(name)
            check(!same())
            assertNull(store.read(name) { error("missing file") })
        } finally {
            if (path.exists()) store.remove(name)
        }
    }
}
