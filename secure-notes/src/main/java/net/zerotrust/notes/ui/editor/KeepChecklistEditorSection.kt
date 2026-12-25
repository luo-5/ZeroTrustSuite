package net.zerotrust.notes.ui.editor

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectVerticalDragGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Add
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.DragIndicator
import androidx.compose.material.icons.rounded.KeyboardArrowDown
import androidx.compose.material.icons.rounded.KeyboardArrowUp
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import net.zerotrust.notes.ChecklistItem
import net.zerotrust.notes.currentKeepPalette

@Composable
fun KeepChecklistEditorSection(editorState: NoteEditorState) {
    val palette = currentKeepPalette()
    val uncheckedList = editorState.checklistItems.filter { !it.isChecked }
    val checkedList = editorState.checklistItems.filter { it.isChecked }

    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(4.dp)
    ) {
        uncheckedList.forEach { item ->
            key(item.id) {
                KeepChecklistEditorRow(
                    item = item,
                    shouldRequestFocus = editorState.pendingFocusItemId == item.id,
                    onFocusRequested = {
                        if (editorState.pendingFocusItemId == item.id) {
                            editorState.pendingFocusItemId = null
                        }
                    },
                    onMoveStep = { stepDelta ->
                        editorState.moveUncheckedItemRelative(item.id, stepDelta)
                    },
                    onCheckedChange = { checked ->
                        editorState.toggleChecklistItem(item.id, checked)
                    },
                    onTextChange = { newText ->
                        editorState.updateChecklistItemText(item.id, newText)
                    },
                    onDeleteItem = {
                        editorState.deleteChecklistItem(item.id)
                    },
                    onAddNewItemBelow = {
                        editorState.addChecklistItemBelow(item.id)
                    }
                )
            }
        }

        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier
                .fillMaxWidth()
                .clickable { editorState.addChecklistItemBelow() }
                .padding(vertical = 10.dp, horizontal = 4.dp)
        ) {
            Icon(
                imageVector = Icons.Rounded.Add,
                contentDescription = "添加列表项",
                tint = palette.textSecondary,
                modifier = Modifier.size(20.dp)
            )
            Spacer(modifier = Modifier.width(12.dp))
            Text(text = "添加列表项", fontSize = 15.sp, color = palette.textSecondary)
        }

        if (checkedList.isNotEmpty()) {
            HorizontalDivider(
                color = palette.divider,
                thickness = 0.8.dp,
                modifier = Modifier.padding(vertical = 6.dp)
            )

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { editorState.showCheckedItems = !editorState.showCheckedItems }
                    .padding(vertical = 6.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(
                        imageVector = if (editorState.showCheckedItems) {
                            Icons.Rounded.KeyboardArrowDown
                        } else {
                            Icons.Rounded.KeyboardArrowUp
                        },
                        contentDescription = null,
                        tint = palette.textSecondary,
                        modifier = Modifier.size(20.dp)
                    )
                    Spacer(modifier = Modifier.width(6.dp))
                    Text(
                        text = "已完成 ${checkedList.size} 项",
                        fontSize = 14.sp,
                        color = palette.textSecondary
                    )
                }

                TextButton(
                    onClick = { editorState.clearCheckedItems() },
                    contentPadding = PaddingValues(horizontal = 8.dp, vertical = 0.dp)
                ) {
                    Text("清除已完成", fontSize = 12.sp, color = palette.textMuted)
                }
            }

            AnimatedVisibility(visible = editorState.showCheckedItems) {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    checkedList.forEach { item ->
                        key(item.id) {
                            KeepChecklistEditorRow(
                                item = item,
                                onCheckedChange = { checked -> editorState.toggleChecklistItem(item.id, checked) },
                                onTextChange = { newText -> editorState.updateChecklistItemText(item.id, newText) },
                                onDeleteItem = { editorState.deleteChecklistItem(item.id) }
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun KeepChecklistEditorRow(
    item: ChecklistItem,
    shouldRequestFocus: Boolean = false,
    onFocusRequested: () -> Unit = {},
    onMoveStep: ((Int) -> Unit)? = null,
    onCheckedChange: (Boolean) -> Unit,
    onTextChange: (String) -> Unit,
    onDeleteItem: () -> Unit,
    onAddNewItemBelow: (() -> Unit)? = null
) {
    val palette = currentKeepPalette()
    val focusRequester = remember { FocusRequester() }
    val density = LocalDensity.current
    val currentMoveStep by rememberUpdatedState(onMoveStep)
    val rowThresholdPx = with(density) { 34.dp.toPx() }

    LaunchedEffect(shouldRequestFocus) {
        if (shouldRequestFocus) {
            focusRequester.requestFocus()
            onFocusRequested()
        }
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 3.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        if (onMoveStep != null) {
            Icon(
                imageVector = Icons.Rounded.DragIndicator,
                contentDescription = "按住拖动调整顺序",
                tint = palette.textMuted.copy(alpha = 0.65f),
                modifier = Modifier
                    .size(20.dp)
                    .pointerInput(item.id) {
                        var accumulatedDragY = 0f
                        detectVerticalDragGestures(
                            onDragStart = { accumulatedDragY = 0f },
                            onDragEnd = { accumulatedDragY = 0f },
                            onDragCancel = { accumulatedDragY = 0f }
                        ) { change, dragAmount ->
                            change.consume()
                            accumulatedDragY += dragAmount
                            while (accumulatedDragY >= rowThresholdPx) {
                                currentMoveStep?.invoke(1)
                                accumulatedDragY -= rowThresholdPx
                            }
                            while (accumulatedDragY <= -rowThresholdPx) {
                                currentMoveStep?.invoke(-1)
                                accumulatedDragY += rowThresholdPx
                            }
                        }
                    }
            )
            Spacer(modifier = Modifier.width(6.dp))
        } else {
            Spacer(modifier = Modifier.width(26.dp))
        }

        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier
                .size(20.dp)
                .background(if (item.isChecked) palette.primary else Color.Transparent, RoundedCornerShape(4.dp))
                .border(1.5.dp, if (item.isChecked) palette.primary else palette.textSecondary, RoundedCornerShape(4.dp))
                .clickable { onCheckedChange(!item.isChecked) }
        ) {
            if (item.isChecked) {
                Icon(
                    imageVector = Icons.Rounded.Check,
                    contentDescription = "已勾选",
                    tint = palette.fabContent,
                    modifier = Modifier.size(14.dp)
                )
            }
        }

        Spacer(modifier = Modifier.width(12.dp))

        BasicTextField(
            value = item.text,
            onValueChange = onTextChange,
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
            keyboardActions = KeyboardActions(onNext = { onAddNewItemBelow?.invoke() }),
            textStyle = TextStyle(
                fontSize = 16.sp,
                color = if (item.isChecked) palette.textMuted else palette.textPrimary,
                textDecoration = if (item.isChecked) TextDecoration.LineThrough else TextDecoration.None,
                lineHeight = 22.sp
            ),
            cursorBrush = SolidColor(palette.primary),
            modifier = Modifier
                .weight(1f)
                .focusRequester(focusRequester),
            decorationBox = { innerTextField ->
                if (item.text.isEmpty()) {
                    Text(text = "列表项", fontSize = 16.sp, color = palette.textMuted)
                }
                innerTextField()
            }
        )

        IconButton(onClick = onDeleteItem, modifier = Modifier.size(28.dp)) {
            Icon(
                imageVector = Icons.Rounded.Close,
                contentDescription = "删除此项",
                tint = palette.textMuted,
                modifier = Modifier.size(16.dp)
            )
        }
    }
}
