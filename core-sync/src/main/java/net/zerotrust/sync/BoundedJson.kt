package net.zerotrust.sync

object BoundedJson {
    // Bound recursive JSON parsing on Android and JVM without counting quoted delimiters.
    fun checkJsonDepth(json: String): String {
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
}
