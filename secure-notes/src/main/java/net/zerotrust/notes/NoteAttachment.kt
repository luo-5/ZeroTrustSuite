package net.zerotrust.notes

import androidx.compose.runtime.Immutable
import net.zerotrust.crypto.SecureBytes
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import java.util.Base64
import java.util.UUID

@Immutable
data class NoteAttachment(
    val id: String,
    val mimeType: String,
    val width: Int,
    val height: Int,
    val sizeBytes: Int,
    val sha256: String,
    val dataBase64: String
) {
    init {
        require(id.isNotBlank() && id.length <= 128) { "图片标识无效" }
        require(mimeType == "image/jpeg" || mimeType == "image/webp") { "不支持的图片格式" }
        require(width in 1..MAX_EDGE && height in 1..MAX_EDGE) { "图片尺寸超过限制" }
        require(sizeBytes in 1..MAX_BYTES && dataBase64.length == (sizeBytes + 2) / 3 * 4) { "图片大小无效或超过 512 KiB" }
        require(sha256.length == 64 && sha256.all { it in "0123456789abcdef" }) { "图片摘要无效" }
    }

    fun <T> useImageBytes(block: (ByteArray) -> T): T =
        SecureBytes.use(Base64.getDecoder().decode(dataBase64)) { bytes ->
            require(bytes.size == sizeBytes && digest(bytes) == sha256) { "图片校验失败" }
            block(bytes)
        }

    fun toJson() = JSONObject().apply {
        put("id", id)
        put("mimeType", mimeType)
        put("width", width)
        put("height", height)
        put("sizeBytes", sizeBytes)
        put("sha256", sha256)
        put("dataBase64", dataBase64)
    }

    override fun toString(): String = "NoteAttachment(<private>)"

    companion object {
        const val MAX_BYTES = 512 * 1024
        const val MAX_EDGE = 1600
        const val MAX_COUNT = 4

        fun fromEncoded(bytes: ByteArray, width: Int, height: Int, mimeType: String = "image/jpeg"): NoteAttachment {
            require(bytes.size in 1..MAX_BYTES) { "图片大小无效或超过 512 KiB" }
            return NoteAttachment(
                UUID.randomUUID().toString(), mimeType, width, height, bytes.size,
                digest(bytes), Base64.getEncoder().encodeToString(bytes)
            )
        }

        private fun digest(bytes: ByteArray): String =
            SecureBytes.use(MessageDigest.getInstance("SHA-256").digest(bytes)) { hash ->
                hash.joinToString("") { "%02x".format(it) }
            }

        fun fromJson(json: JSONObject): NoteAttachment = NoteAttachment(
            json.getString("id"), json.getString("mimeType"), json.getInt("width"), json.getInt("height"),
            json.getInt("sizeBytes"), json.getString("sha256"), json.getString("dataBase64")
        ).also { it.useImageBytes { Unit } }

        fun parseList(note: JSONObject): List<NoteAttachment> {
            if (!note.has("attachments")) return emptyList()
            val items = note.getJSONArray("attachments")
            require(items.length() <= MAX_COUNT) { "每篇记事最多添加 4 张图片" }
            return List(items.length()) { fromJson(items.getJSONObject(it)) }
        }

        fun serialize(items: List<NoteAttachment>): JSONArray = JSONArray().apply { items.forEach { put(it.toJson()) } }
    }
}
