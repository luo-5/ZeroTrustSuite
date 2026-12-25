package net.zerotrust.authenticator.nfc

import net.zerotrust.authenticator.OtpType
import net.zerotrust.authenticator.TotpAccount
import net.zerotrust.crypto.AeadCipher
import net.zerotrust.crypto.Argon2Kdf
import net.zerotrust.crypto.Base32Codec
import net.zerotrust.crypto.WipeableByteArrayOutputStream
import java.io.ByteArrayInputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.util.Arrays
import java.util.Locale
import java.util.zip.CRC32
import java.util.zip.Deflater
import java.util.zip.Inflater

/**
 * NFC 紧凑二进制冷备 V1 历史兼容编解码与共享压缩工具（只读解密历史 `zt:v` V1 卡片）。
 */
internal object NfcCompactCodecV1Legacy {

    const val VAULT_BINARY_VERSION_V1: Byte = 0x01
    private const val MAX_DECOMPRESSED_BYTES = 256 * 1024

    const val COMP_RAW: Byte = 0x00
    const val COMP_DEFLATE: Byte = 0x01

    const val FLAG_HOTP = 0x01
    const val FLAG_ALGO_SHIFT = 1
    const val FLAG_ALGO_MASK = 0x03
    const val FLAG_DIGITS_SHIFT = 3
    const val FLAG_DIGITS_MASK = 0x03
    const val FLAG_PINNED = 0x20
    const val FLAG_NON_DEFAULT_PERIOD = 0x40
    const val FLAG_RAW_UTF8_SECRET = 0x80

    val VAULT_AAD_V1 = "ZT_NFC_VAULT_V1".toByteArray(Charsets.UTF_8)

    fun decryptV1Blob(
        encBlob: ByteArray,
        cleanPass: CharArray,
        argon2Iterations: Int,
        argon2MemoryKb: Int,
        argon2Parallelism: Int
    ): List<TotpAccount> {
        val salt = encBlob.copyOfRange(0, Argon2Kdf.DEFAULT_SALT_LENGTH)
        val aeadBytes = encBlob.copyOfRange(Argon2Kdf.DEFAULT_SALT_LENGTH, encBlob.size)
        val key = Argon2Kdf.deriveKey(
            passwordChars = cleanPass,
            salt = salt,
            iterations = argon2Iterations,
            memoryKb = argon2MemoryKb,
            parallelism = argon2Parallelism
        )
        var packedPlain: ByteArray? = null
        var rawBinary: ByteArray? = null
        return try {
            packedPlain = key.use { dk ->
                AeadCipher.decrypt(aeadBytes, dk, VAULT_AAD_V1)
            }
            rawBinary = unpackCompressed(packedPlain)
            deserializeAccountsBinaryV1(rawBinary)
        } finally {
            packedPlain?.let { Arrays.fill(it, 0.toByte()) }
            rawBinary?.let { Arrays.fill(it, 0.toByte()) }
        }
    }

    fun serializeAccountsBinaryV1(accounts: List<TotpAccount>): ByteArray {
        val baos = WipeableByteArrayOutputStream()
        val out = DataOutputStream(baos)
        return try {
            out.writeByte(VAULT_BINARY_VERSION_V1.toInt())
            out.writeShort(accounts.size)

            for (acc in accounts) {
                val algoBits = when (acc.algorithm.uppercase(Locale.US)) {
                    "HMACSHA256", "SHA256" -> 1
                    "HMACSHA512", "SHA512" -> 2
                    else -> 0
                }
                val digitsBits = when (acc.digits.coerceIn(6, 8)) {
                    7 -> 1
                    8 -> 2
                    else -> 0
                }
                val nonDefaultPeriod = acc.otpType == OtpType.TOTP && acc.period != 30
                var rawUtf8Secret = false
                val secretBytes = try {
                    val decoded = Base32Codec.decode(acc.secretKey)
                    if (decoded.isEmpty()) {
                        rawUtf8Secret = true
                        acc.secretKey.toByteArray(Charsets.UTF_8)
                    } else {
                        decoded
                    }
                } catch (_: Exception) {
                    rawUtf8Secret = true
                    acc.secretKey.toByteArray(Charsets.UTF_8)
                }

                try {
                    var flags = 0
                    if (acc.otpType == OtpType.HOTP) flags = flags or FLAG_HOTP
                    flags = flags or (algoBits shl FLAG_ALGO_SHIFT)
                    flags = flags or (digitsBits shl FLAG_DIGITS_SHIFT)
                    if (acc.isPinned) flags = flags or FLAG_PINNED
                    if (nonDefaultPeriod) flags = flags or FLAG_NON_DEFAULT_PERIOD
                    if (rawUtf8Secret) flags = flags or FLAG_RAW_UTF8_SECRET

                    out.writeByte(flags)
                    if (nonDefaultPeriod) out.writeShort(acc.period.coerceIn(5, 300))
                    if (acc.otpType == OtpType.HOTP) out.writeLong(acc.counter)

                    val issuerBytes = acc.issuer.toByteArray(Charsets.UTF_8)
                    val clippedIssuer = if (issuerBytes.size > 255) issuerBytes.copyOf(255) else issuerBytes
                    out.writeByte(clippedIssuer.size)
                    out.write(clippedIssuer)

                    val nameBytes = acc.name.toByteArray(Charsets.UTF_8)
                    val clippedName = if (nameBytes.size > 255) nameBytes.copyOf(255) else nameBytes
                    out.writeByte(clippedName.size)
                    out.write(clippedName)

                    require(secretBytes.size <= 255) { "单条密钥字节数超限 (${secretBytes.size})" }
                    out.writeByte(secretBytes.size)
                    out.write(secretBytes)
                } finally {
                    Arrays.fill(secretBytes, 0.toByte())
                }
            }
            out.flush()
            baos.toByteArrayAndWipe()
        } finally {
            baos.close()
        }
    }

    fun deserializeAccountsBinaryV1(raw: ByteArray): List<TotpAccount> {
        val inp = DataInputStream(ByteArrayInputStream(raw))
        val ver = inp.readByte()
        if (ver != VAULT_BINARY_VERSION_V1) {
            throw IllegalArgumentException("不支持的 V1 紧凑账号格式版本: $ver")
        }
        val count = inp.readUnsignedShort()
        val now = System.currentTimeMillis()
        val result = ArrayList<TotpAccount>(count)

        for (i in 0 until count) {
            val flags = inp.readUnsignedByte()
            val isHotp = (flags and FLAG_HOTP) != 0
            val algo = when ((flags ushr FLAG_ALGO_SHIFT) and FLAG_ALGO_MASK) {
                1 -> "HmacSHA256"
                2 -> "HmacSHA512"
                else -> "HmacSHA1"
            }
            val digits = when ((flags ushr FLAG_DIGITS_SHIFT) and FLAG_DIGITS_MASK) {
                1 -> 7
                2 -> 8
                else -> 6
            }
            val isPinned = (flags and FLAG_PINNED) != 0
            val hasNonDefaultPeriod = (flags and FLAG_NON_DEFAULT_PERIOD) != 0
            val isRawUtf8Secret = (flags and FLAG_RAW_UTF8_SECRET) != 0

            val period = if (hasNonDefaultPeriod) inp.readUnsignedShort().coerceIn(5, 300) else 30
            val counter = if (isHotp) inp.readLong() else 0L

            val issuer = readShortUtf8(inp)
            val name = readShortUtf8(inp)
            val secretBytes = readShortBytes(inp)
            val secretStr = try {
                if (isRawUtf8Secret) String(secretBytes, Charsets.UTF_8) else Base32Codec.encode(secretBytes)
            } finally {
                Arrays.fill(secretBytes, 0.toByte())
            }

            result.add(
                TotpAccount(
                    name = name,
                    issuer = issuer,
                    secretKey = secretStr,
                    digits = digits,
                    period = period,
                    algorithm = algo,
                    otpType = if (isHotp) OtpType.HOTP else OtpType.TOTP,
                    counter = counter,
                    isPinned = isPinned,
                    updatedAt = now
                )
            )
        }
        return result
    }

    fun packWithOptimalCompression(raw: ByteArray): ByteArray {
        val deflater = Deflater(Deflater.BEST_COMPRESSION, true)
        val out = WipeableByteArrayOutputStream(raw.size)
        val buf = ByteArray(1024)
        var deflated: ByteArray? = null
        return try {
            deflater.setInput(raw)
            deflater.finish()
            while (!deflater.finished()) {
                val n = deflater.deflate(buf)
                if (n > 0) out.write(buf, 0, n) else break
            }
            deflated = out.toByteArrayAndWipe()
            if (deflated.size < raw.size) {
                ByteArray(1 + deflated.size).also {
                    it[0] = COMP_DEFLATE
                    System.arraycopy(deflated, 0, it, 1, deflated.size)
                }
            } else {
                ByteArray(1 + raw.size).also {
                    it[0] = COMP_RAW
                    System.arraycopy(raw, 0, it, 1, raw.size)
                }
            }
        } finally {
            deflated?.let { Arrays.fill(it, 0.toByte()) }
            deflater.end()
            out.close()
            Arrays.fill(buf, 0.toByte())
        }
    }

    fun unpackCompressed(packed: ByteArray): ByteArray {
        require(packed.isNotEmpty()) { "解压数据为空" }
        return when (packed[0]) {
            COMP_RAW -> packed.copyOfRange(1, packed.size)
            COMP_DEFLATE -> {
                val inflater = Inflater(true)
                val out = WipeableByteArrayOutputStream()
                val buf = ByteArray(1024)
                try {
                    inflater.setInput(packed, 1, packed.size - 1)
                    var total = 0
                    while (!inflater.finished()) {
                        val n = inflater.inflate(buf)
                        if (n > 0) {
                            total += n
                            if (total > MAX_DECOMPRESSED_BYTES) {
                                throw SecurityException("解压数据超过安全上限，拒绝处理")
                            }
                            out.write(buf, 0, n)
                        } else if (inflater.needsInput() || inflater.needsDictionary()) {
                            break
                        }
                    }
                    out.toByteArrayAndWipe()
                } finally {
                    inflater.end()
                    out.close()
                    Arrays.fill(buf, 0.toByte())
                }
            }
            else -> throw IllegalArgumentException("未知压缩格式标志: ${packed[0]}")
        }
    }

    fun readShortUtf8(inp: DataInputStream): String {
        val len = inp.readUnsignedByte()
        val buf = ByteArray(len)
        inp.readFully(buf)
        return String(buf, Charsets.UTF_8)
    }

    fun readShortBytes(inp: DataInputStream): ByteArray {
        val len = inp.readUnsignedByte()
        val buf = ByteArray(len)
        inp.readFully(buf)
        return buf
    }

    fun computeCrc32(bytes: ByteArray, offset: Int = 0, length: Int = bytes.size): Int {
        val crc = CRC32()
        crc.update(bytes, offset, length)
        return crc.value.toInt()
    }
}
