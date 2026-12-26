package net.zerotrust.authenticator.migration

import java.io.ByteArrayInputStream
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import net.zerotrust.authenticator.OtpType
import net.zerotrust.authenticator.TotpAccount
import net.zerotrust.authenticator.ui.AuthTransferBuffer
import net.zerotrust.authenticator.ui.VaultSessionGuard
import net.zerotrust.crypto.SecureBytes
import org.bouncycastle.crypto.generators.SCrypt
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class TokenMigrationTest {
    private val random = SecureRandom()
    private fun bytes(size: Int) = ByteArray(size).also { random.nextBytes(it) }
    private fun hex(data: ByteArray) = data.joinToString("") { "%02x".format(it) }
    private fun b64(data: ByteArray) = Base64.getEncoder().encodeToString(data)
    private val secret = "JBSWY3DPEHPK3PXP"
    private val db = """{"entries":[
        {"type":"totp","issuer":"发行方","name":"one","favorite":true,
         "info":{"secret":"$secret","algo":"SHA256","digits":8,"period":60}},
        {"type":"hotp","issuer":"issuer","name":"two","info":{"secret":"$secret","counter":7000000000}}
    ]}"""
    private val services = """[
        {"name":"site","secret":"$secret","otp":{"issuer":"issuer","account":"me","algorithm":"SHA512",
         "period":15,"digits":8,"tokenType":"TOTP"}},
        {"name":"second","secret":"$secret","otp":{"tokenType":"HOTP","counter":9}},
        {"name":"other","secret":"$secret","tokenType":"TOTP","algorithm":"SHA-1"}
    ]"""
    private val password = "  合成 test password  "

    private fun encrypt(key: ByteArray, iv: ByteArray, plain: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
        return cipher.doFinal(plain)
    }

    private fun aesParts(key: ByteArray, plain: ByteArray): Pair<ByteArray, JSONObject> {
        val nonce = bytes(12)
        val all = encrypt(key, nonce, plain)
        val params = JSONObject().put("nonce", hex(nonce)).put("tag", hex(all.copyOfRange(all.size - 16, all.size)))
        return all.copyOf(all.size - 16) to params
    }

    private fun encryptedAegis(): JSONObject {
        val salt = bytes(32)
        return SecureBytes.use(bytes(32)) { master ->
            val derived = SecureBytes.use(password.toByteArray()) { SCrypt.generate(it, salt, 1024, 8, 1, 32) }
            val (key, params) = SecureBytes.use(derived) { aesParts(it, master) }
            val (vault, vaultParams) = SecureBytes.use(db.toByteArray()) { aesParts(master, it) }
            val slot = JSONObject().put("type", 1).put("salt", hex(salt)).put("n", 1024).put("r", 8).put("p", 1)
                .put("key", hex(key)).put("key_params", params)
            val slots = JSONArray().put(JSONObject().put("type", 0)).put(slot)
            val header = JSONObject().put("slots", slots).put("params", vaultParams)
            JSONObject().put("version", 1).put("db", b64(vault)).put("header", header)
        }
    }

    private fun encryptedTwoFas(): JSONObject {
        val salt = bytes(256)
        val iv = bytes(12)
        val spec = PBEKeySpec(password.toCharArray(), salt, 10000, 256)
        val key = try {
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        } finally { spec.clearPassword() }
        val data = SecureBytes.use(key) { k -> SecureBytes.use(services.toByteArray()) { encrypt(k, iv, it) } }
        return JSONObject().put("services", JSONArray())
            .put("servicesEncrypted", listOf(data, salt, iv).joinToString(":") { b64(it) })
    }

    private fun decode(raw: String, pass: String? = null): MigrationDocument {
        val chars = pass?.toCharArray()
        return SecureBytes.use(raw.toByteArray()) {
            val result = TokenMigration.decode(it, chars)
            if (chars != null) assertTrue(chars.all { ch -> ch.code == 0 })
            result
        }
    }

    private fun expectEncrypted(obj: JSONObject, format: TokenFormat): MigrationDocument.Parsed {
        val raw = obj.toString()
        assertEquals(MigrationDocument.PasswordRequired(format), decode(raw))
        assertTrue(decode(raw, "incorrect") is MigrationDocument.Invalid)
        return decode(raw, password) as MigrationDocument.Parsed
    }

    @Test
    fun aegisPlainAndEncryptedAreEquivalent() {
        val plain = decode("""{"db":$db}""") as MigrationDocument.Parsed
        val encrypted = expectEncrypted(encryptedAegis(), TokenFormat.AEGIS)
        for (result in listOf(plain, encrypted)) {
            assertEquals(0, result.invalid)
            assertEquals(2, result.accounts.size)
            val first = result.accounts.first()
            assertEquals("发行方", first.issuer)
            assertEquals("HmacSHA256", first.algorithm)
            assertTrue(first.isPinned)
            assertEquals(8, first.digits)
            assertEquals(60, first.period)
            assertEquals(7_000_000_000, result.accounts.last().counter)
        }
    }

    @Test
    fun twoFasPlainAndEncryptedImportNestedOtpAndFallbackNames() {
        val plain = decode("""{"services":$services,"servicesEncrypted":null}""") as MigrationDocument.Parsed
        val encrypted = expectEncrypted(encryptedTwoFas(), TokenFormat.TWO_FAS)
        for (result in listOf(plain, encrypted)) {
            assertEquals(3, result.accounts.size)
            assertEquals("issuer", result.accounts.first().issuer)
            assertEquals("me", result.accounts.first().name)
            assertEquals("HmacSHA512", result.accounts.first().algorithm)
            assertEquals(15, result.accounts.first().period)
            assertEquals("second", result.accounts[1].name)
            assertEquals(9L, result.accounts[1].counter)
            assertEquals(OtpType.HOTP, result.accounts[1].otpType)
        }
    }

    @Test
    fun enteListSkipsCommentsAndReportsInvalidLines() {
        val result = decode("\uFEFF#header\r\n\notpauth://hotp/site:me?secret=$secret&counter=8\r\n" +
            "otpauth://totp/site:user?secret=$secret&period=15\n# blank\nbad\n" +
            "otpauth://hotp/test?secret=$secret&counter=-1") as MigrationDocument.Parsed
        assertEquals(2, result.invalid)
        assertEquals(2, result.accounts.size)
        assertEquals(8L, result.accounts.first().counter)
        assertEquals(15, result.accounts.last().period)
    }

    @Test
    fun standardUriExportRoundTripsAndBuffersAreWiped() {
        val accounts = (decode("""{"db":$db}""") as MigrationDocument.Parsed).accounts
        val uris = AuthTransferBuffer.exportUris(accounts)
        val buffer = AuthTransferBuffer()
        buffer.prepare(uris, true)
        assertNull(buffer.consume(false))
        val roundTrip = TokenMigration.decode(uris) as MigrationDocument.Parsed
        assertEquals(accounts.map { it.toOtpAuthUri() }, roundTrip.accounts.map { it.toOtpAuthUri() })
        val replacement = bytes(16)
        buffer.prepare(replacement, false)
        assertTrue(uris.all { it == 0.toByte() })
        val pending = bytes(16)
        buffer.requestImport()
        buffer.retainEncryptedImport(pending)
        buffer.clear()
        assertTrue(pending.all { it == 0.toByte() })
        assertTrue(replacement.all { it == 0.toByte() })
        assertNull(buffer.copyEncryptedImport())
        assertFalse(buffer.consumeImportRequest())
    }

    @Test
    fun unsupportedRowsCountAndErrorsDoNotEchoInput() {
        val result = decode("""{"services":[
            {"secret":"$secret","tokenType":"STEAM"},{"secret":"$secret","algorithm":"MD5"},
            {"secret":"invalid!"},{"secret":"$secret","digits":50},null]}""") as MigrationDocument.Parsed
        assertEquals(5, result.invalid)
        for (raw in listOf("$secret{", """{"db":""", "{}","{".repeat(60), """{"servicesEncrypted":"bad"}""")) {
            val error = decode(raw, password) as MigrationDocument.Invalid
            assertFalse(error.message.contains(secret))
            assertFalse(error.message.contains(password))
        }
        assertEquals(MigrationDocument.NativeBackup, decode("""{"magic":"ZT_ENVELOPE_V3"}"""))
    }

    @Test
    fun refusesUnboundedScryptWorkAndCorruptedTags() {
        val header = encryptedAegis()
        header.getJSONObject("header").getJSONArray("slots").getJSONObject(1).put("n", Int.MAX_VALUE)
        assertTrue(decode(header.toString(), password) is MigrationDocument.Invalid)
        val broken = encryptedAegis()
        broken.getJSONObject("header").getJSONObject("params").put("tag", "00".repeat(16))
        assertTrue(decode(broken.toString(), password) is MigrationDocument.Invalid)
    }

    @Test
    fun deduplicationOnlyAdvancesMatchingHotpCounters() {
        val local = TotpAccount(name = "label", issuer = "issuer", secretKey = secret,
            otpType = OtpType.HOTP, counter = 8, isPinned = true)
        val duplicate = local.copy(id = "other", issuer = " ISSUER ", secretKey = secret.lowercase(), isPinned = false)
        val result = TokenImportPlan.create(listOf(local), listOf(duplicate.copy(counter = 2),
            duplicate.copy(counter = 12), duplicate.copy(counter = 12), local.copy(otpType = OtpType.TOTP)))
        assertEquals(1, result.added)
        assertEquals(1, result.advanced)
        assertEquals(2, result.skipped)
        assertEquals(2, result.accounts.map { it.id }.distinct().size)
        val existing = result.accounts.first()
        assertEquals(local.id, existing.id)
        assertEquals(12L, existing.counter)
        assertTrue(existing.isPinned)
        assertFalse(result.report(2).contains(secret))
    }

    @Test
    fun selectingAnImportDoesNotPermitReadingAcrossLockAndReopen() {
        val session = VaultSessionGuard()
        val gen = session.current()
        SecureBytes.use(bytes(18_000)) { source ->
            val stream = object : ByteArrayInputStream(source) {
                override fun read(b: ByteArray, off: Int, len: Int): Int {
                    session.invalidateOnLock()
                    return super.read(b, off, minOf(128, len))
                }
            }
            assertThrows(IllegalStateException::class.java) {
                AuthTransferBuffer.readDocument(stream) {
                    check(session.isActive(gen) { false })
                }
            }
            assertEquals(source.size - 128, stream.available())
        }
    }
}
