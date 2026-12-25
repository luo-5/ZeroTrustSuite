package net.zerotrust.notes

import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.ContentCopy
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import net.zerotrust.crypto.SecureClipboard

/**
 * 自适应多主题轻量代码块与富文本渲染组件
 */
@Composable
fun MarkdownViewer(
    markdownText: String,
    modifier: Modifier = Modifier,
    onChecklistToggled: ((lineIndex: Int, newChecked: Boolean) -> Unit)? = null
) {
    val palette = currentKeepPalette()
    val lines = remember(markdownText) { markdownText.lines() }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        var inCodeBlock = false
        val codeBlockBuffer = StringBuilder()
        var codeLanguage = ""

        lines.forEachIndexed { index, line ->
            val trimmed = line.trim()

            if (trimmed.startsWith("```")) {
                if (inCodeBlock) {
                    CodeBlockView(
                        language = codeLanguage,
                        code = codeBlockBuffer.toString().trimEnd(),
                        palette = palette
                    )
                    codeBlockBuffer.clear()
                    inCodeBlock = false
                    codeLanguage = ""
                } else {
                    inCodeBlock = true
                    codeLanguage = trimmed.removePrefix("```").trim()
                }
                return@forEachIndexed
            }

            if (inCodeBlock) {
                codeBlockBuffer.append(line).append("\n")
                return@forEachIndexed
            }

            RenderMarkdownLine(
                index = index,
                trimmed = trimmed,
                palette = palette,
                onChecklistToggled = onChecklistToggled
            )
        }

        if (inCodeBlock && codeBlockBuffer.isNotEmpty()) {
            CodeBlockView(
                language = codeLanguage,
                code = codeBlockBuffer.toString().trimEnd(),
                palette = palette
            )
        }
    }
}

@Composable
private fun RenderMarkdownLine(
    index: Int,
    trimmed: String,
    palette: KeepSemanticPalette,
    onChecklistToggled: ((lineIndex: Int, newChecked: Boolean) -> Unit)?
) {
    when {
        trimmed.startsWith("# ") -> Text(
            text = trimmed.substring(2).trim(),
            fontSize = 20.sp,
            fontWeight = FontWeight.Bold,
            color = palette.textPrimary,
            modifier = Modifier.padding(top = 10.dp, bottom = 4.dp)
        )
        trimmed.startsWith("## ") -> Text(
            text = trimmed.substring(3).trim(),
            fontSize = 18.sp,
            fontWeight = FontWeight.Bold,
            color = palette.textPrimary,
            modifier = Modifier.padding(top = 8.dp, bottom = 3.dp)
        )
        trimmed.startsWith("### ") -> Text(
            text = trimmed.substring(4).trim(),
            fontSize = 16.sp,
            fontWeight = FontWeight.SemiBold,
            color = palette.textPrimary,
            modifier = Modifier.padding(top = 6.dp, bottom = 2.dp)
        )
        trimmed.startsWith("> ") -> Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(vertical = 3.dp)
        ) {
            Box(
                modifier = Modifier
                    .width(3.dp)
                    .height(22.dp)
                    .background(palette.primary, RoundedCornerShape(2.dp))
            )
            Spacer(modifier = Modifier.width(10.dp))
            Text(
                text = renderFormattedInlineText(trimmed.substring(2), palette),
                color = palette.textSecondary,
                fontSize = 14.sp,
                fontStyle = FontStyle.Italic,
                lineHeight = 20.sp
            )
        }
        trimmed.startsWith("- [x] ") || trimmed.startsWith("* [x] ") -> Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier
                .fillMaxWidth()
                .clickable(enabled = onChecklistToggled != null) {
                    onChecklistToggled?.invoke(index, false)
                }
                .padding(vertical = 3.dp)
        ) {
            Box(
                contentAlignment = Alignment.Center,
                modifier = Modifier
                    .size(18.dp)
                    .background(palette.primary, RoundedCornerShape(4.dp))
            ) {
                Icon(
                    imageVector = Icons.Rounded.Check,
                    contentDescription = "已完成",
                    tint = palette.fabContent,
                    modifier = Modifier.size(14.dp)
                )
            }
            Spacer(modifier = Modifier.width(10.dp))
            Text(
                text = trimmed.substring(6),
                color = palette.textMuted,
                fontSize = 15.sp,
                textDecoration = TextDecoration.LineThrough
            )
        }
        trimmed.startsWith("- [ ] ") || trimmed.startsWith("* [ ] ") -> Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier
                .fillMaxWidth()
                .clickable(enabled = onChecklistToggled != null) {
                    onChecklistToggled?.invoke(index, true)
                }
                .padding(vertical = 3.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(18.dp)
                    .border(1.5.dp, palette.textMuted, RoundedCornerShape(4.dp))
            )
            Spacer(modifier = Modifier.width(10.dp))
            Text(
                text = trimmed.substring(6),
                color = palette.textPrimary,
                fontSize = 15.sp
            )
        }
        trimmed.startsWith("- ") || trimmed.startsWith("* ") -> Row(
            verticalAlignment = Alignment.Top,
            modifier = Modifier.padding(vertical = 2.dp)
        ) {
            Box(
                modifier = Modifier
                    .padding(top = 8.dp)
                    .size(5.dp)
                    .background(palette.primary, CircleShape)
            )
            Spacer(modifier = Modifier.width(10.dp))
            Text(
                text = renderFormattedInlineText(trimmed.substring(2), palette),
                color = palette.textPrimary,
                fontSize = 15.sp,
                lineHeight = 22.sp
            )
        }
        trimmed == "---" || trimmed == "***" -> HorizontalDivider(
            color = palette.divider,
            thickness = 1.dp,
            modifier = Modifier.padding(vertical = 8.dp)
        )
        trimmed.isNotEmpty() -> Text(
            text = renderFormattedInlineText(trimmed, palette),
            color = palette.textPrimary,
            fontSize = 15.sp,
            lineHeight = 22.sp
        )
        else -> Spacer(modifier = Modifier.height(4.dp))
    }
}

@Composable
fun CodeBlockView(
    language: String,
    code: String,
    palette: KeepSemanticPalette = currentKeepPalette()
) {
    val context = LocalContext.current

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 4.dp)
            .background(palette.surfaceVariant.copy(alpha = 0.7f), RoundedCornerShape(10.dp))
            .border(0.8.dp, palette.divider, RoundedCornerShape(10.dp))
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(
                    palette.divider.copy(alpha = 0.45f),
                    RoundedCornerShape(topStart = 10.dp, topEnd = 10.dp)
                )
                .padding(horizontal = 12.dp, vertical = 5.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = language.ifBlank { "CODE" }.uppercase(),
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold,
                color = palette.textSecondary
            )
            IconButton(
                onClick = {
                    SecureClipboard.copySensitiveText(
                        context = context,
                        label = "代码片段",
                        sensitiveText = code,
                        autoClearSeconds = 30
                    )
                    Toast.makeText(context, "代码已安全复制 (30秒自动销毁)", Toast.LENGTH_SHORT).show()
                },
                modifier = Modifier.size(24.dp)
            ) {
                Icon(
                    imageVector = Icons.Rounded.ContentCopy,
                    contentDescription = "复制",
                    tint = palette.textSecondary,
                    modifier = Modifier.size(14.dp)
                )
            }
        }
        Text(
            text = code,
            fontFamily = FontFamily.Monospace,
            fontSize = 13.sp,
            color = palette.textPrimary,
            lineHeight = 18.sp,
            modifier = Modifier.padding(12.dp)
        )
    }
}
