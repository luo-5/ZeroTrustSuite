package net.zerotrust.notes.ui.components

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Timer
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.produceState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.delay
import net.zerotrust.notes.KeepSemanticPalette
import net.zerotrust.notes.NoteExpiry

@Composable
internal fun NoteExpiryChip(expiresAt: Long, palette: KeepSemanticPalette, hidden: Boolean = false) {
    if (hidden || expiresAt <= 0) return
    val now by produceState(System.currentTimeMillis(), expiresAt) {
        value = System.currentTimeMillis()
        while (value < expiresAt) {
            delay((expiresAt - value).coerceIn(1, 60_000))
            value = System.currentTimeMillis()
        }
    }
    val label = NoteExpiry.label(expiresAt, now, hidden) ?: return
    Surface(
        color = palette.chipBg, shape = RoundedCornerShape(10.dp),
        modifier = Modifier.padding(vertical = 6.dp)
    ) {
        Row(
            Modifier.padding(horizontal = 8.dp, vertical = 4.dp),
            horizontalArrangement = Arrangement.spacedBy(4.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(Icons.Rounded.Timer, null, Modifier.size(14.dp), tint = palette.textSecondary)
            Text(label, style = MaterialTheme.typography.labelSmall, color = palette.textSecondary,
                maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
    }
}
