package net.zerotrust.ui

import com.google.zxing.BinaryBitmap
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.BitMatrix
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import java.io.IOException
import java.io.OutputStream
import java.time.Instant
import java.util.UUID
import kotlinx.coroutines.CancellationException
import net.zerotrust.crypto.SyncKeyStore
import net.zerotrust.sync.SyncNamespace
import net.zerotrust.ui.sync.EmergencyKitLayout
import net.zerotrust.ui.sync.KitBuffers
import net.zerotrust.ui.sync.KitFont
import net.zerotrust.ui.sync.KitFormatException
import net.zerotrust.ui.sync.KitMetadata
import net.zerotrust.ui.sync.KitPage
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class EmergencyKitTest {
    private val layout = EmergencyKitLayout
    private val address = "https://name:private@relay.example.com:8443/api/sync?secret=hidden#frag"

    @Test
    fun metadataContainsOnlyScopeDateTruncatedFingerprintAndSanitizedAddress() {
        val key = UUID.randomUUID().toString().toCharArray()
        try {
            val auth = KitMetadata.from(SyncNamespace.AUTHENTICATOR, address, key, Instant.EPOCH)
            val notes = KitMetadata.from(SyncNamespace.SECURE_NOTES, address, key, Instant.EPOCH)
            assertEquals("Authenticator", auth.scope)
            assertEquals("Secure Notes", notes.scope)
            assertEquals("1970-01-01 00:00 UTC", auth.date)
            assertEquals("relay.example.com:8443/api/sync", auth.relay)
            assertEquals(SyncKeyStore.deriveVaultId(key, "authenticator").take(12), auth.fingerprint)
            assertNotEquals(auth.fingerprint, notes.fingerprint)
            assertFalse(auth.toString().contains("hidden"))
            assertFalse(auth.toString().contains(String(key)))
            assertEquals("(not configured)", KitMetadata.safeAddress("invalid"))
            assertTrue(KitMetadata.safeAddress("https://relay.example.com/" + "x".repeat(120)).length <= 93)
        } finally {
            key.fill('\u0000')
        }
    }

    private class Page : KitPage {
        val labels = mutableListOf<String>()
        val secrets = mutableListOf<String>()
        override fun text(value: String, x: Int, y: Int, size: Int, font: KitFont) {
            labels.add(value)
            assertTrue(x in 0..595 && y in 0..842)
        }
        override fun confidential(value: CharArray, range: IntRange, x: Int, y: Int, size: Int) {
            secrets.add(value.concatToString(range.first, range.last + 1))
            assertTrue(x in 0..595 && y in 0..842)
        }
        override fun fill(x: Float, y: Float, width: Float, height: Float) {
            assertTrue(x >= 0 && y >= 0 && x + width <= 595 && y + height <= 842)
        }
    }

    @Test
    fun oneA4PagePrintsTheAdmissionSecretOnlyWithExplicitConsent() {
        val key = UUID.randomUUID().toString().repeat(4).toCharArray()
        val admission = UUID.randomUUID().toString().toCharArray()
        try {
            val meta = KitMetadata.from(SyncNamespace.SECURE_NOTES, address, key, Instant.EPOCH)
            assertEquals(595, EmergencyKitLayout.WIDTH)
            assertEquals(842, EmergencyKitLayout.HEIGHT)
            for (consent in listOf(false, true)) {
                val page = Page()
                layout.draw(page, meta, key, admission, consent)
                assertEquals(String(key) + (if (consent) String(admission) else ""), page.secrets.joinToString(""))
                val text = page.labels.joinToString()
                assertTrue(text.contains("ZeroTrustSuite Emergency Recovery Kit"))
                assertTrue(text.contains("zt_recovery_cli.py"))
                assertTrue(text.contains("NFC Shamir"))
                assertFalse(text.contains(String(admission)))
                assertFalse(text.contains("private"))
                assertFalse(text.contains("hidden"))
            }
        } finally {
            key.fill('\u0000')
            admission.fill('\u0000')
        }
    }

    @Test
    fun refusesUnprintableOrExcessivelyLongKeysInsteadOfTruncatingThem() {
        for (key in listOf("test\nvalue", "a".repeat(513))) {
            val chars = key.toCharArray()
            try {
                val meta = KitMetadata.from(SyncNamespace.AUTHENTICATOR, address, chars, Instant.EPOCH)
                assertThrows(KitFormatException::class.java) { layout.draw(Page(), meta, chars, null, false) }
            } finally {
                chars.fill('\u0000')
            }
        }
    }

    @Test
    fun qrContainsExactlyTheUtf8KeyAndIsClearedOnReturn() {
        val text = "演示-" + UUID.randomUUID().toString()
        val key = text.toCharArray()
        lateinit var captured: BitMatrix
        try {
            layout.withQr(key) { matrix ->
                captured = matrix
                val side = matrix.width * 6
                val pixels = IntArray(side * side) { if (matrix[it % side / 6, it / side / 6]) 0 else 0xffffff }
                try {
                    val source = RGBLuminanceSource(side, side, pixels)
                    val decoded = QRCodeReader().decode(BinaryBitmap(HybridBinarizer(source)))
                    assertEquals(text, decoded.text)
                } finally {
                    pixels.fill(0)
                }
            }
            assertNull(captured.enclosingRectangle)
        } finally {
            key.fill('\u0000')
        }
    }

    @Test
    fun successfulAndFailedWritesClearTheExactBuffers() {
        for (failure in listOf(false, true)) {
            val holder = KitBuffers()
            val key = charArrayOf('s')
            val relay = charArrayOf('a')
            val token = holder.generation
            val data = holder.render(token, key, relay) { ByteArray(10) { 1 } }
            assertEquals('\u0000', key.single())
            assertEquals('\u0000', relay.single())
            var count = 0
            val sink = object : OutputStream() {
                override fun write(b: Int) {
                    if (failure) throw IOException()
                    count++
                }
            }
            if (failure) assertThrows(IOException::class.java) { holder.write(token, data, sink) { true } }
            else holder.write(token, data, sink) { true }
            assertEquals(if (failure) 0 else 10, count)
            assertTrue(data.all { it == 0.toByte() })
        }
    }

    @Test
    fun lockDuringRenderWipesSecretsAndRejectsLateOutput() {
        val holder = KitBuffers()
        val key = charArrayOf('k')
        val admission = charArrayOf('a')
        val pdf = byteArrayOf(4, 5)
        val token = holder.generation
        assertThrows(CancellationException::class.java) {
            holder.render(token, key, admission) {
                holder.clear()
                assertEquals('\u0000', key.single())
                assertEquals('\u0000', admission.single())
                pdf
            }
        }
        assertTrue(pdf.all { it == 0.toByte() })
        assertNotEquals(token, holder.generation)
    }

    @Test
    fun lockDuringSafWriteStopsFurtherChunksAndWipesData() {
        val holder = KitBuffers()
        val ticket = holder.generation
        val pdf = holder.render(ticket, charArrayOf('x'), null) { ByteArray(20_000) { 5 } }
        var calls = 0
        val sink = object : OutputStream() {
            override fun write(b: Int) = error("Expected a chunk")
            override fun write(b: ByteArray, off: Int, len: Int) {
                calls++
                holder.clear()
                assertTrue(b.all { it == 0.toByte() })
            }
        }
        assertThrows(CancellationException::class.java) { holder.write(ticket, pdf, sink) { true } }
        assertEquals(1, calls)
    }
}
