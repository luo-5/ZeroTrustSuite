package net.zerotrust.authenticator.ui

import java.io.InputStream
import net.zerotrust.authenticator.TotpAccount
import net.zerotrust.authenticator.migration.TokenMigration
import net.zerotrust.crypto.SecureBytes
import net.zerotrust.crypto.WipeableByteArrayOutputStream

/** Retained across rotation only. A lock or process recreation invalidates outstanding SAF callbacks. */
internal class AuthTransferBuffer {
    private var importRequested = false
    private var encryptedImport: ByteArray? = null
    private var pendingUris: ByteArray? = null
    private var pendingBackup: ByteArray? = null

    @Synchronized fun requestImport() { importRequested = true }

    @Synchronized fun consumeImportRequest(): Boolean = importRequested.also { importRequested = false }

    @Synchronized fun retainEncryptedImport(bytes: ByteArray?) {
        encryptedImport?.fill(0)
        encryptedImport = bytes
    }

    @Synchronized fun copyEncryptedImport(): ByteArray? = encryptedImport?.clone()

    @Synchronized fun prepare(bytes: ByteArray, plaintext: Boolean) {
        clearExports()
        if (plaintext) pendingUris = bytes else pendingBackup = bytes
    }

    @Synchronized fun consume(plaintext: Boolean): ByteArray? =
        if (plaintext) pendingUris.also { pendingUris = null } else pendingBackup.also { pendingBackup = null }

    private fun clearExports() {
        pendingUris?.fill(0)
        pendingUris = null
        pendingBackup?.fill(0)
        pendingBackup = null
    }

    @Synchronized fun clear() {
        clearExports()
        retainEncryptedImport(null)
        importRequested = false
    }

    companion object {
        fun readDocument(input: InputStream): ByteArray = WipeableByteArrayOutputStream(8192).use { out ->
            val chunk = ByteArray(8192)
            try {
                while (true) {
                    val n = input.read(chunk)
                    if (n < 0) break
                    require(n > 0 && n <= TokenMigration.MAX_BYTES - out.size())
                    out.write(chunk, 0, n)
                }
                out.toByteArrayAndWipe()
            } finally {
                chunk.fill(0)
            }
        }

        fun exportUris(accounts: List<TotpAccount>): ByteArray = WipeableByteArrayOutputStream().use { out ->
            val active = accounts.filterNot { it.isTrashed }
            require(active.isNotEmpty())
            active.forEach { account ->
                SecureBytes.use(account.toOtpAuthUri().toByteArray()) { row ->
                    require(row.none { it == 13.toByte() || it == 10.toByte() })
                    out.write(row)
                    out.write(10)
                }
            }
            out.toByteArrayAndWipe()
        }
    }
}
