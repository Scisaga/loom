package io.github.scisaga.loom.security

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.system.Os
import android.system.OsConstants
import java.io.File
import java.io.FileOutputStream
import java.nio.file.StandardCopyOption
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class EncryptedStore(context: Context) {
    private val directory = context.filesDir.resolve("protected").apply { mkdirs() }
    private val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }

    fun put(name: String, plaintext: ByteArray) {
        putAndReadBack(name, plaintext).fill(0)
    }

    // The result is decrypted from the actual target after atomic replacement,
    // never a copy of the caller's expected input. The caller owns and clears it.
    internal fun putAndReadBack(name: String, plaintext: ByteArray): ByteArray = synchronized(storageLock) {
        validateName(name)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, encryptionKey(allowCreate = true))
        val ciphertext = cipher.doFinal(plaintext)
        val encoded = byteArrayOf(FORMAT_VERSION, cipher.iv.size.toByte()) + cipher.iv + ciphertext
        val target = directory.resolve(name)
        val temporary = File(directory, ".$name.tmp")
        val previous = target.takeIf(File::exists)?.readBytes()
        writeSynced(temporary, encoded)
        val temporaryReadback = decrypt(temporary.readBytes())
        try {
            check(temporaryReadback.contentEquals(plaintext)) { "受保护临时数据回读不一致" }
        } finally {
            temporaryReadback.fill(0)
        }
        java.nio.file.Files.move(
            temporary.toPath(),
            target.toPath(),
            StandardCopyOption.ATOMIC_MOVE,
            StandardCopyOption.REPLACE_EXISTING,
        )
        syncDirectory()
        try {
            val readback = checkNotNull(get(name)) { "受保护数据原子写入回读缺失" }
            if (!readback.contentEquals(plaintext)) {
                readback.fill(0)
                error("受保护数据原子写入回读不一致")
            }
            readback
        } catch (failure: Throwable) {
            // Only failed acceptance restores exact prior ciphertext. Runtime failure
            // cannot enter this path or restore a superseded authorization.
            runCatching {
                if (previous == null) {
                    check(target.delete()) { "无法撤回未通过回读的数据" }
                } else {
                    writeSynced(temporary, previous)
                    java.nio.file.Files.move(
                        temporary.toPath(), target.toPath(),
                        StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING,
                    )
                }
                syncDirectory()
            }.exceptionOrNull()?.let(failure::addSuppressed)
            throw failure
        }
    }

    private fun writeSynced(file: File, bytes: ByteArray) {
        FileOutputStream(file).use {
            it.write(bytes)
            it.fd.sync()
        }
    }

    fun get(name: String): ByteArray? = read(name, null)

    // A running configuration wait can stay open while the exact encrypted
    // record and Keystore handle are unchanged. This check returns no record.
    // Every actual read, including before accepting a response, still decrypts.
    internal fun read(name: String, observe: ((() -> Boolean) -> Unit)?): ByteArray? = synchronized(storageLock) {
        validateName(name)
        val file = directory.resolve(name)
        if (!file.exists()) return@synchronized null
        val encoded = file.readBytes()
        val key = encryptionKey(allowCreate = false)
        val value = decrypt(encoded, key)
        observe?.invoke {
            synchronized(storageLock) {
                file.exists() && encoded.contentEquals(file.readBytes()) && encryptionKey(allowCreate = false) == key
            }
        }
        value
    }

    internal fun recordNames(): Set<String>? = synchronized(storageLock) {
        directory.list()?.toSet()
    }

    fun preserve(source: String, target: String) = synchronized(storageLock) {
        validateName(source)
        validateName(target)
        require(source != target)
        val original = directory.resolve(source).readBytes()
        decrypt(original).fill(0)
        val evidence = directory.resolve(target)
        if (!evidence.exists()) {
            val temporary = File(directory, ".$target.tmp")
            writeSynced(temporary, original)
            check(temporary.readBytes().contentEquals(original)) { "原始密文保全失败" }
            java.nio.file.Files.move(temporary.toPath(), evidence.toPath(), StandardCopyOption.ATOMIC_MOVE)
            syncDirectory()
        }
        check(evidence.readBytes().contentEquals(original)) { "保全位置已有不同原始密文" }
    }

    private fun decrypt(encoded: ByteArray, key: SecretKey = encryptionKey(allowCreate = false)): ByteArray {
        require(encoded.size >= 2 + 12 + 16 && encoded[0] == FORMAT_VERSION) { "受保护数据格式无效" }
        val ivSize = encoded[1].toInt() and 0xff
        require(ivSize in 12..16 && encoded.size > 2 + ivSize + 15) { "受保护数据 IV 无效" }
        val offset = 2 + ivSize
        return Cipher.getInstance(TRANSFORMATION).run {
            init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, encoded, 2, ivSize))
            doFinal(encoded, offset, encoded.size - offset)
        }
    }

    fun remove(name: String) = synchronized(storageLock) {
        validateName(name)
        val file = directory.resolve(name)
        if (file.exists()) {
            check(file.delete()) { "无法清除受保护数据" }
            syncDirectory()
        }
    }

    internal fun fileForTest(name: String): File = directory.resolve(name)

    private fun syncDirectory() {
        check(directory.isDirectory) { "受保护存储目录不存在" }
        val descriptor = Os.open(directory.absolutePath, OsConstants.O_RDONLY, 0)
        try { Os.fsync(descriptor) } finally { Os.close(descriptor) }
    }

    private fun encryptionKey(allowCreate: Boolean): SecretKey {
        if (!allowCreate) return requireExistingEncryptionKey(keyStore)
        return existingOrCreateEncryptionKey(keyStore) {
            check(directory.listFiles()?.none { it.isFile } == true) {
                "受保护存储的 Keystore 密钥缺失；原始数据已保留"
            }
            KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE).run {
                init(
                    KeyGenParameterSpec.Builder(
                        STORAGE_ALIAS,
                        KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                    ).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                        .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                        .setRandomizedEncryptionRequired(true)
                        .build(),
                )
                generateKey()
            }
        }
    }

    private fun validateName(name: String) {
        require(name.matches(protectedNamePattern)) { "受保护数据名称无效" }
    }

    companion object {
        private val storageLock = Any()
        private val protectedNamePattern = Regex("[a-z0-9][a-z0-9.-]{0,63}")
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val STORAGE_ALIAS = "loom-private-storage-v1"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val FORMAT_VERSION: Byte = 1

        internal fun requireExistingEncryptionKey(keyStore: KeyStore): SecretKey {
            val key = keyStore.getKey(STORAGE_ALIAS, null)
            check(key is SecretKey) { "受保护存储的 Keystore 密钥缺失或类型不符；原始数据已保留" }
            return key
        }

        internal fun existingOrCreateEncryptionKey(keyStore: KeyStore, create: () -> SecretKey): SecretKey {
            val key = keyStore.getKey(STORAGE_ALIAS, null)
            if (key != null) {
                check(key is SecretKey) { "受保护存储的 Keystore 密钥类型不符；原始数据已保留" }
                return key
            }
            check(!keyStore.containsAlias(STORAGE_ALIAS)) { "受保护存储别名已被占用；原始数据已保留" }
            return create()
        }
    }
}
