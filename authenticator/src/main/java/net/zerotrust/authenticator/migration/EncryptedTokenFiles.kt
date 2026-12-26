package net.zerotrust.authenticator.migration

import java.util.Base64
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import net.zerotrust.crypto.CharUtils
import net.zerotrust.crypto.SecureBytes
import org.bouncycastle.crypto.generators.SCrypt
import org.json.JSONObject

/** Decodes only password-protected exports, never device-bound biometric slots. */
internal object EncryptedTokenFiles {
    fun openAegis(root: JSONObject, password: CharArray): ByteArray {
        val header = root.getJSONObject("header")
        val slots = header.getJSONArray("slots")
        val passwordSlots = (0 until slots.length()).mapNotNull(slots::optJSONObject)
            .filter { it.optInt("type", -1) == 1 }
        require(passwordSlots.size in 1..4)
        for (slot in passwordSlots) {
            val master = try {
                unwrap(slot, password)
            } catch (_: AEADBadTagException) {
                continue
            }
            return SecureBytes.use(master) { key ->
                require(key.size == 32)
                openTagged(key, header.getJSONObject("params"), unbase64(root.getString("db")))
            }
        }
        throw AEADBadTagException()
    }

    private fun unwrap(slot: JSONObject, password: CharArray): ByteArray {
        val n = slot.get("n").toString().toInt()
        val r = slot.get("r").toString().toInt()
        val p = slot.get("p").toString().toInt()
        // Covers Aegis' N=32768, r=8, p=1. Bound both workspace and total work.
        require(n in 2..131072 && n and (n - 1) == 0 && r in 1..32 && p in 1..16)
        require(n.toLong() * r <= 524288 && n.toLong() * r * p <= 1048576)
        val salt = hex(slot.getString("salt"), 8..128)
        return SecureBytes.use(salt) {
            val wrappingKey = SecureBytes.use(CharUtils.charsToUtf8Bytes(password)) { bytes ->
                SCrypt.generate(bytes, salt, n, r, p, 32)
            }
            SecureBytes.use(wrappingKey) { key ->
                openTagged(key, slot.getJSONObject("key_params"), hex(slot.getString("key"), 32..32))
            }
        }
    }

    private fun openTagged(key: ByteArray, params: JSONObject, data: ByteArray): ByteArray =
        SecureBytes.use(data) { ciphertext ->
            SecureBytes.use(hex(params.getString("nonce"), 12..12)) { nonce ->
                SecureBytes.use(hex(params.getString("tag"), 16..16)) { tag ->
                    SecureBytes.use(ciphertext + tag) { decrypt(key, nonce, it) }
                }
            }
        }

    fun openTwoFas(encoded: String, password: CharArray): ByteArray {
        val parts = encoded.split(':', limit = 4)
        require(parts.size == 3)
        return SecureBytes.use(unbase64(parts[1])) { salt ->
            require(salt.size in 8..512)
            val spec = PBEKeySpec(password, salt, 10_000, 256)
            val derived = try {
                SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
            } finally {
                spec.clearPassword()
            }
            SecureBytes.use(derived) { key ->
                SecureBytes.use(unbase64(parts[2])) { nonce ->
                    require(nonce.size == 12)
                    SecureBytes.use(unbase64(parts[0])) { decrypt(key, nonce, it) }
                }
            }
        }
    }

    private fun decrypt(key: ByteArray, nonce: ByteArray, data: ByteArray): ByteArray {
        require(data.size >= 16)
        return Cipher.getInstance("AES/GCM/NoPadding").run {
            init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
            doFinal(data)
        }
    }

    private fun hex(text: String, size: IntRange): ByteArray {
        require(text.length % 2 == 0 && text.length / 2 in size && text.all { it.digitToIntOrNull(16) != null })
        return ByteArray(text.length / 2) { index ->
            (text[index * 2].digitToInt(16) * 16 + text[index * 2 + 1].digitToInt(16)).toByte()
        }
    }

    private fun unbase64(text: String): ByteArray =
        Base64.getDecoder().decode(text.filterNot(Char::isWhitespace))
}
