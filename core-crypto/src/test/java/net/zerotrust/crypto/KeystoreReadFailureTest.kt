package net.zerotrust.crypto

import java.nio.file.Files
import java.security.UnrecoverableKeyException
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class KeystoreReadFailureTest {
    @Test
    fun unavailableKeyLeavesHealthyFileInPlaceWithoutCorruptionCopies() {
        val dir = Files.createTempDirectory("zt_read").toFile()
        try {
            val file = dir.resolve("sample.enc").apply { writeText("sample") }
            val errors = listOf(
                BiometricKeyInvalidatedException("test"),
                IllegalStateException(UnrecoverableKeyException()),
                SecurityException("locked")
            )
            for (error in errors) {
                val result = runCatching { KeystoreBlobStore.throwReadFailure(file, error) }.exceptionOrNull()
                assertTrue(result is SecurityException)
                assertFalse(result is VaultCorruptException)
                assertEquals("sample", file.readText())
                assertEquals(1, dir.listFiles()!!.size)
            }
        } finally {
            dir.deleteRecursively()
        }
    }
}
