package net.zerotrust.notes

import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.withStyle

fun renderFormattedInlineText(
    raw: String,
    palette: KeepSemanticPalette = DarkKeepPalette
): AnnotatedString {
    return buildAnnotatedString {
        var index = 0
        while (index < raw.length) {
            when {
                raw.startsWith("**", index) -> {
                    val end = raw.indexOf("**", index + 2)
                    if (end != -1) {
                        withStyle(SpanStyle(fontWeight = FontWeight.Bold, color = palette.textPrimary)) {
                            append(raw.substring(index + 2, end))
                        }
                        index = end + 2
                    } else {
                        append(raw[index]); index++
                    }
                }
                raw.startsWith("~~", index) -> {
                    val end = raw.indexOf("~~", index + 2)
                    if (end > index + 2 && !raw.substring(index + 2, end).contains('\n')) {
                        withStyle(SpanStyle(textDecoration = TextDecoration.LineThrough, color = palette.textMuted)) {
                            append(raw.substring(index + 2, end))
                        }
                        index = end + 2
                    } else {
                        append(raw[index]); index++
                    }
                }
                raw.startsWith("*", index) && !raw.startsWith("**", index) -> {
                    val end = findSingleClosingAsterisk(raw, index + 1)
                    if (end > index + 1) {
                        withStyle(SpanStyle(fontStyle = FontStyle.Italic, color = palette.textPrimary)) {
                            append(raw.substring(index + 1, end))
                        }
                        index = end + 1
                    } else {
                        append(raw[index]); index++
                    }
                }
                raw.startsWith("`", index) -> {
                    val end = raw.indexOf("`", index + 1)
                    if (end != -1) {
                        withStyle(
                            SpanStyle(
                                fontFamily = FontFamily.Monospace,
                                background = palette.chipBg,
                                color = palette.primary
                            )
                        ) {
                            append(" " + raw.substring(index + 1, end) + " ")
                        }
                        index = end + 1
                    } else {
                        append(raw[index]); index++
                    }
                }
                else -> {
                    append(raw[index]); index++
                }
            }
        }
    }
}

fun hasMarkdownFormatting(text: String): Boolean {
    if (text.isBlank()) return false
    if (text.contains("```") || text.contains("**") || text.contains("~~") || text.contains("`")) {
        return true
    }
    if (hasInlineSingleAsteriskItalic(text)) return true
    return text.lines().any { rawLine ->
        val trimmed = rawLine.trim()
        trimmed.startsWith("# ") ||
            trimmed.startsWith("## ") ||
            trimmed.startsWith("### ") ||
            trimmed.startsWith("> ") ||
            trimmed.startsWith("- ") ||
            trimmed.startsWith("* ") ||
            trimmed == "---" ||
            trimmed == "***"
    }
}

private fun hasInlineSingleAsteriskItalic(text: String): Boolean {
    var i = 0
    while (i < text.length) {
        if (text[i] == '*') {
            if (i + 1 < text.length && text[i + 1] == '*') {
                i += 2
                continue
            }
            if (i + 1 < text.length && !text[i + 1].isWhitespace()) {
                val end = findSingleClosingAsterisk(text, i + 1)
                if (end > i + 1) return true
            }
        }
        i++
    }
    return false
}

private fun findSingleClosingAsterisk(raw: String, startIndex: Int): Int {
    if (startIndex >= raw.length || raw[startIndex].isWhitespace()) return -1
    var i = startIndex
    while (i < raw.length) {
        val ch = raw[i]
        if (ch == '\n') return -1
        if (ch == '*') {
            if (i + 1 < raw.length && raw[i + 1] == '*') {
                i += 2
                continue
            }
            return if (i > startIndex && !raw[i - 1].isWhitespace()) i else -1
        }
        i++
    }
    return -1
}
