package net.zerotrust.notes

import net.zerotrust.crypto.SecureBytes
import org.json.JSONArray

/** Count UTF-8 bytes, including JSON escaping, attachment Base64 and deletion markers.
 * Keep headroom for the V3 metadata and Android JSON's escaped Base64 separators
 * before the final 4:3 expansion into a 16 MiB relay request.
 */
internal object NotesVaultEncoding {
    const val MAX_BYTES = 12 * 1024 * 1024
    const val V3_RESERVE = 256 * 1024
    const val LIMIT_MESSAGE = "金库编码后超过 12 MiB 预算（含同步预留空间），请移除图片或清理回收站"
    private const val START = "{\"notes\":["
    private const val END = "],\"deleted_ids\":"

    fun requireFits(notes: List<SecureNote>, deleted: Set<String>) {
        SecureBytes.use(encode(notes, deleted)) { Unit }
    }

    fun encode(
        notes: List<SecureNote>,
        deleted: Set<String>,
        local: Boolean = false,
        forUndo: Boolean = false
    ): ByteArray {
        val rows = ArrayList<ByteArray>()
        val end = END + JSONArray().apply { deleted.forEach { put(it) } }.toString() + "}"
        return SecureBytes.use(end.toByteArray()) { tail ->
            var size = START.length + tail.size.toLong()
            try {
                require(forUndo || size + V3_RESERVE <= MAX_BYTES) { LIMIT_MESSAGE }
                for (note in notes) {
                    if (!local && (note.isEffectivelyBlank() || note.id in deleted)) continue
                    val bytes = note.toJson().toString().toByteArray()
                    if (rows.isNotEmpty()) size++
                    rows.add(bytes)
                    size += bytes.size
                    require(forUndo || size + V3_RESERVE <= MAX_BYTES) { LIMIT_MESSAGE }
                }
                val prefix = if (local) "[" else START
                val suffix = if (local) byteArrayOf(']'.code.toByte()) else tail
                val output = ByteArray(Math.toIntExact(size - START.length - tail.size + prefix.length + suffix.size))
                prefix.toByteArray().copyInto(output)
                var pos = prefix.length
                rows.forEachIndexed { index, bytes ->
                    if (index > 0) output[pos++] = ','.code.toByte()
                    bytes.copyInto(output, pos)
                    pos += bytes.size
                }
                suffix.copyInto(output, pos)
                output
            } finally {
                rows.forEach { it.fill(0) }
            }
        }
    }
}
