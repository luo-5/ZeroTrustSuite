package net.zerotrust.authenticator

import net.zerotrust.crypto.KeystoreBlobStore
import net.zerotrust.crypto.VaultCorruptException
import java.io.File
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

internal class FakeAesGcmVaultBackend(
    private val v1KeyBytes: ByteArray = ByteArray(32) { 0x11 },
    private val v2KeyBytes: ByteArray = ByteArray(32) { 0x22 }
) : AccountStorage.VaultCipherBackend {
    private val rng = SecureRandom()

    fun encryptLegacyV1(plainBytes: ByteArray): ByteArray {
        val iv = ByteArray(12).also { rng.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(v1KeyBytes, "AES"), GCMParameterSpec(128, iv))
        return KeystoreBlobStore.packFrame(iv, cipher.doFinal(plainBytes))
    }

    override fun readMigrating(file: File, purposeAad: ByteArray): Pair<ByteArray, Boolean> {
        val raw = file.readBytes()
        return try {
            if (KeystoreBlobStore.isV2Frame(raw)) {
                decryptBytesV2(raw, purposeAad) to false
            } else {
                val (iv, ct) = KeystoreBlobStore.unpackFrame(raw)
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(v1KeyBytes, "AES"), GCMParameterSpec(128, iv))
                cipher.doFinal(ct) to true
            }
        } catch (e: Exception) {
            val backup = KeystoreBlobStore.isolateCorruptFile(file)
            throw VaultCorruptException("corrupt", backup, e)
        }
    }

    override fun writeV2(file: File, plainBytes: ByteArray, purposeAad: ByteArray) {
        KeystoreBlobStore.writeAtomicRawBytes(file, encryptBytesV2(plainBytes, purposeAad))
    }

    override fun encryptBytesV2(plainBytes: ByteArray, purposeAad: ByteArray): ByteArray {
        val iv = ByteArray(12).also { rng.nextBytes(it) }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(v2KeyBytes, "AES"), GCMParameterSpec(128, iv))
        cipher.updateAAD(purposeAad)
        return KeystoreBlobStore.packFrameV2(iv, cipher.doFinal(plainBytes))
    }

    override fun decryptBytesV2(framedBytes: ByteArray, purposeAad: ByteArray): ByteArray {
        val (iv, ct) = KeystoreBlobStore.unpackFrameV2(framedBytes)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(v2KeyBytes, "AES"), GCMParameterSpec(128, iv))
        cipher.updateAAD(purposeAad)
        return cipher.doFinal(ct)
    }
}
