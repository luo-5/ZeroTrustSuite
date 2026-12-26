package net.zerotrust.sync

import org.json.JSONObject
import java.util.Base64

/**
 * ZeroTrustEnvelopeV3 严格解析与安全边界校验辅助模块：
 * 1. 严格提取 PEM 装甲区间（ARMOR_HEADER ~ ARMOR_FOOTER 及兼容的历史 NOTES VAULT 装甲头），
 *    忽略未认证 preamble 键值行且防止 preamble 中包含 `{` / `}` 破坏 JSON 边界；
 * 2. 强制 strict Base64.getDecoder() 解码（拒绝空白符、换行及非法字符）；
 * 3. 强制 JSON 整数/长整型/字符串类型校验（禁止 `"3"` / `3.9` 等宽松隐式强转）；
 * 4. 校验 deviceId 不含控制字符且长度受控。
 */
internal object EnvelopeV3Parsing {

    private val PEM_BEGIN_REGEX = Regex("^-----BEGIN ([A-Z0-9 _-]+)-----\\z")
    private val HEX_64_REGEX = Regex("^[0-9a-fA-F]{64}\\z")
    private val PEM_PREAMBLE_LINE_REGEX = Regex("^[A-Za-z][A-Za-z0-9_-]{0,31}:.*")

    internal data class ParsedEnvelopeParts(
        val metadata: ZeroTrustEnvelopeV3.EnvelopeMetadata,
        val rawNamespace: String,
        val saltBytes: ByteArray,
        val cipherBytes: ByteArray
    )

    fun extractJsonSubstring(rawJsonOrArmored: String): String {
        val raw = rawJsonOrArmored.trim()
        if (raw.isEmpty()) {
            throw IllegalArgumentException("Invalid envelope text: empty input")
        }

        if (raw.startsWith("-----BEGIN ") ||
            raw.contains(ZeroTrustEnvelopeV3.ARMOR_HEADER) ||
            raw.contains("-----BEGIN ZEROTRUST ")
        ) {
            return checkJsonDepth(extractFromPemArmor(raw))
        }

        if (!raw.startsWith("{") || !raw.endsWith("}")) {
            throw IllegalArgumentException("Invalid envelope text: JSON object not found")
        }
        return checkJsonDepth(raw)
    }

    // Bound recursive JSON parsing on Android and JVM without counting quoted delimiters.
    private fun checkJsonDepth(json: String): String {
        var depth = 0
        var quoted = false
        var escaped = false
        for (c in json) {
            if (escaped) escaped = false
            else if (quoted && c == '\\') escaped = true
            else if (c == '"') quoted = !quoted
            else if (!quoted) {
                when (c) {
                    '{', '[' -> require(++depth <= 32) { "Envelope nesting too deep" }
                    '}', ']' -> require(--depth >= 0) { "Unbalanced envelope" }
                }
            }
        }
        require(!quoted && depth == 0) { "Truncated envelope" }
        return json
    }

    private fun extractFromPemArmor(raw: String): String {
        val lines = raw.replace("\r\n", "\n").replace('\r', '\n').split('\n')
        val firstNonBlankIdx = lines.indexOfFirst { it.isNotBlank() }
        if (firstNonBlankIdx < 0) {
            throw IllegalArgumentException("Invalid armored envelope: empty")
        }
        val beginLine = lines[firstNonBlankIdx].trim()
        val match = PEM_BEGIN_REGEX.matchEntire(beginLine)
            ?: throw IllegalArgumentException("Invalid armored envelope: malformed BEGIN header")
        val armorLabel = match.groupValues[1]
        val expectedFooter = "-----END $armorLabel-----"

        val footerIdx = lines.indexOfLast { it.trim() == expectedFooter }
        if (footerIdx <= firstNonBlankIdx) {
            throw IllegalArgumentException("Invalid armored envelope: missing matching END footer")
        }
        for (i in (footerIdx + 1) until lines.size) {
            if (lines[i].isNotBlank()) {
                throw IllegalArgumentException("Invalid armored envelope: trailing content after END footer")
            }
        }

        val innerLines = lines.subList(firstNonBlankIdx + 1, footerIdx)
        var bodyStart = 0
        while (bodyStart < innerLines.size) {
            val trimmed = innerLines[bodyStart].trim()
            if (trimmed.isEmpty()) {
                bodyStart++
                break
            }
            if (trimmed.startsWith("{")) {
                break
            }
            if (!PEM_PREAMBLE_LINE_REGEX.matches(trimmed)) {
                throw IllegalArgumentException("Invalid armored envelope: unexpected preamble line")
            }
            bodyStart++
        }
        while (bodyStart < innerLines.size && innerLines[bodyStart].isBlank()) {
            bodyStart++
        }
        val body = innerLines.subList(bodyStart, innerLines.size).joinToString("\n").trim()
        if (!body.startsWith("{") || !body.endsWith("}")) {
            throw IllegalArgumentException("Invalid armored envelope: JSON object not found between armor markers")
        }
        return body
    }

    fun parseEnvelopeJson(rawJsonOrArmored: String): JSONObject {
        val jsonStr = extractJsonSubstring(rawJsonOrArmored)
        return try {
            JSONObject(jsonStr)
        } catch (e: Exception) {
            throw IllegalArgumentException("Malformed envelope JSON", e)
        }
    }

    fun parseAndValidateEnvelopeParts(root: JSONObject): ParsedEnvelopeParts {
        val magic = requireStrictString(root, "magic")
        if (magic != ZeroTrustEnvelopeV3.MAGIC) {
            throw SecurityException("Invalid V3 envelope magic: $magic")
        }

        val version = requireStrictInt(root, "version")
        if (version != ZeroTrustEnvelopeV3.VERSION) {
            throw SecurityException("Unsupported V3 envelope version: $version")
        }

        val rawNamespace = requireStrictString(root, "namespace")
        val namespace = try {
            SyncNamespace.fromWireValue(rawNamespace)
        } catch (e: Exception) {
            throw SecurityException("Unsupported V3 envelope namespace: $rawNamespace", e)
        }

        val kdfObj = root.optJSONObject("kdf")
            ?: throw SecurityException("Missing KDF object in V3 envelope")
        val kdf = ZeroTrustEnvelopeV3.KdfParams(
            alg = requireStrictString(kdfObj, "alg"),
            memoryKb = requireStrictInt(kdfObj, "m"),
            iterations = requireStrictInt(kdfObj, "t"),
            parallelism = requireStrictInt(kdfObj, "p")
        )
        kdf.validate()

        val saltB64 = requireStrictString(root, "salt")
        if (saltB64.isEmpty()) {
            throw SecurityException("Missing salt in V3 envelope")
        }
        val saltBytes = decodeStrictBase64(saltB64, "salt")
        if (saltBytes.size !in ZeroTrustEnvelopeV3.MIN_SALT_BYTES..ZeroTrustEnvelopeV3.MAX_SALT_BYTES) {
            throw SecurityException(
                "Salt length out of safe bounds (${ZeroTrustEnvelopeV3.MIN_SALT_BYTES}..${ZeroTrustEnvelopeV3.MAX_SALT_BYTES}): ${saltBytes.size}"
            )
        }

        val seq = requireStrictLong(root, "seq")
        if (seq < 0L) {
            throw SecurityException("Negative seq in V3 envelope: $seq")
        }

        val prevHash = requireStrictString(root, "prevHash")
        validatePrevHashSyntax(prevHash)

        val timestamp = requireStrictLong(root, "timestamp")
        if (timestamp < 0L) {
            throw SecurityException("Negative timestamp in V3 envelope: $timestamp")
        }

        val deviceId = requireStrictString(root, "deviceId")
        validateDeviceId(deviceId)

        val cipherB64 = requireStrictString(root, "ciphertext")
        if (cipherB64.isEmpty()) {
            throw SecurityException("Missing ciphertext in V3 envelope")
        }
        val cipherBytes = decodeStrictBase64(cipherB64, "ciphertext")
        val cipherSha256Hex = ZeroTrustEnvelopeV3.computeCipherSha256Hex(cipherBytes)

        val metadata = ZeroTrustEnvelopeV3.EnvelopeMetadata(
            namespace = namespace,
            seq = seq,
            prevHash = prevHash,
            timestamp = timestamp,
            deviceId = deviceId,
            kdf = kdf,
            saltB64 = saltB64,
            cipherSha256Hex = cipherSha256Hex
        )
        return ParsedEnvelopeParts(
            metadata = metadata,
            rawNamespace = rawNamespace,
            saltBytes = saltBytes,
            cipherBytes = cipherBytes
        )
    }

    fun decodeStrictBase64(value: String, fieldName: String): ByteArray {
        return try {
            Base64.getDecoder().decode(value)
        } catch (e: Exception) {
            throw SecurityException("Malformed strict Base64 $fieldName in V3 envelope", e)
        }
    }

    fun validateDeviceId(deviceId: String) {
        if (deviceId.length > ZeroTrustEnvelopeV3.MAX_DEVICE_ID_LENGTH) {
            throw SecurityException("deviceId exceeds maximum length (${ZeroTrustEnvelopeV3.MAX_DEVICE_ID_LENGTH})")
        }
        for (c in deviceId) {
            if (c.code < 0x20 || c.code == 0x7F) {
                throw SecurityException("deviceId contains illegal control character")
            }
        }
    }

    fun validatePrevHashSyntax(prevHash: String) {
        if (prevHash != ZeroTrustEnvelopeV3.GENESIS_PREV_HASH && !HEX_64_REGEX.matches(prevHash)) {
            throw SecurityException(
                "Invalid prevHash format: must be '${ZeroTrustEnvelopeV3.GENESIS_PREV_HASH}' or 64-char hex"
            )
        }
    }

    fun validateAndNormalizePrevHash(prevHash: String): String {
        val trimmed = prevHash.trim()
        if (trimmed == ZeroTrustEnvelopeV3.GENESIS_PREV_HASH) return ZeroTrustEnvelopeV3.GENESIS_PREV_HASH
        if (!HEX_64_REGEX.matches(trimmed)) {
            throw IllegalArgumentException(
                "Invalid prevHash: must be '${ZeroTrustEnvelopeV3.GENESIS_PREV_HASH}' or 64-char hex"
            )
        }
        return trimmed.lowercase()
    }

    private fun requireStrictString(obj: JSONObject, key: String): String {
        if (!obj.has(key) || obj.isNull(key)) {
            throw SecurityException("Missing required string field '$key' in V3 envelope")
        }
        val raw = obj.opt(key)
        if (raw !is String) {
            throw SecurityException("Field '$key' must be a JSON string in V3 envelope")
        }
        return raw
    }

    private fun requireStrictInt(obj: JSONObject, key: String): Int {
        val longVal = requireStrictLong(obj, key)
        if (longVal < Int.MIN_VALUE || longVal > Int.MAX_VALUE) {
            throw SecurityException("Field '$key' out of Int range in V3 envelope: $longVal")
        }
        return longVal.toInt()
    }

    private fun requireStrictLong(obj: JSONObject, key: String): Long {
        if (!obj.has(key) || obj.isNull(key)) {
            throw SecurityException("Missing required integer field '$key' in V3 envelope")
        }
        return when (val raw = obj.opt(key)) {
            is Int -> raw.toLong()
            is Long -> raw
            is Short -> raw.toLong()
            is Byte -> raw.toLong()
            else -> throw SecurityException("Field '$key' must be a strict JSON integer in V3 envelope")
        }
    }
}
