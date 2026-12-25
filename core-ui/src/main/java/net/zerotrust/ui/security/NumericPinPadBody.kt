package net.zerotrust.ui.security

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.rounded.Backspace
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import net.zerotrust.ui.theme.LocalZeroTrustColors
import net.zerotrust.ui.theme.MonospaceTabularStyle

@Composable
internal fun NumericPinPadBody(
    pinLength: Int,
    minLength: Int,
    maxLength: Int,
    isBusy: Boolean,
    onDigitClick: (Char) -> Unit,
    onBackspace: () -> Unit,
    onClearAll: () -> Unit
) {
    val colors = LocalZeroTrustColors.current
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = colors.surfaceContainerLow,
        border = BorderStroke(1.dp, colors.outlineVariant),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(vertical = 14.dp, horizontal = 12.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                val dotSlots = maxOf(minLength, pinLength).coerceAtMost(maxLength)
                repeat(dotSlots) { index ->
                    val filled = index < pinLength
                    Box(
                        modifier = Modifier
                            .size(12.dp)
                            .clip(CircleShape)
                            .background(if (filled) colors.primary else colors.outlineVariant)
                    )
                }
            }
            Text(
                text = "已输入 $pinLength 位（至少 $minLength 位）",
                style = MonospaceTabularStyle.copy(
                    fontSize = MaterialTheme.typography.labelSmall.fontSize
                ),
                color = colors.textMuted
            )
        }
    }

    val rows = listOf(
        listOf('1', '2', '3'),
        listOf('4', '5', '6'),
        listOf('7', '8', '9')
    )
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        rows.forEach { rowDigits ->
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                rowDigits.forEach { digit ->
                    FilledTonalButton(
                        onClick = { onDigitClick(digit) },
                        enabled = !isBusy && pinLength < maxLength,
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier
                            .weight(1f)
                            .height(48.dp)
                    ) {
                        Text(
                            text = digit.toString(),
                            style = MonospaceTabularStyle.copy(
                                fontSize = MaterialTheme.typography.titleMedium.fontSize,
                                fontWeight = FontWeight.SemiBold
                            )
                        )
                    }
                }
            }
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            TextButton(
                onClick = onClearAll,
                enabled = !isBusy && pinLength > 0,
                modifier = Modifier
                    .weight(1f)
                    .height(48.dp)
            ) {
                Text("清空")
            }
            FilledTonalButton(
                onClick = { onDigitClick('0') },
                enabled = !isBusy && pinLength < maxLength,
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier
                    .weight(1f)
                    .height(48.dp)
            ) {
                Text(
                    text = "0",
                    style = MonospaceTabularStyle.copy(
                        fontSize = MaterialTheme.typography.titleMedium.fontSize,
                        fontWeight = FontWeight.SemiBold
                    )
                )
            }
            FilledTonalButton(
                onClick = onBackspace,
                enabled = !isBusy && pinLength > 0,
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier
                    .weight(1f)
                    .height(48.dp)
            ) {
                Icon(
                    imageVector = Icons.AutoMirrored.Rounded.Backspace,
                    contentDescription = "退格",
                    modifier = Modifier.size(20.dp)
                )
            }
        }
    }
}
