package net.zerotrust.ui.lock

import android.content.Context
import android.nfc.Tag
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.zerotrust.crypto.NfcShamirCodec
import net.zerotrust.crypto.NfcTagHelper
import net.zerotrust.ui.theme.LocalZeroTrustColors
import java.util.Arrays
import java.util.concurrent.atomic.AtomicBoolean

internal fun dispatchLockedShamirTag(
    tag: Tag,
    expectedScope: NfcShamirCodec.AppScope,
    handlingTag: AtomicBoolean,
    scope: CoroutineScope,
    collectedShares: List<NfcShamirCodec.ParsedShareHeader>,
    onSharesUpdated: (List<NfcShamirCodec.ParsedShareHeader>) -> Unit,
    onKeyRecovered: (CharArray) -> Unit,
    onNeedsPassphrase: () -> Unit,
    onStatus: (String, Boolean) -> Unit
) {
    if (!handlingTag.compareAndSet(false, true)) return
    scope.launch {
        try {
            val readRes = withContext(Dispatchers.IO) {
                NfcTagHelper.readExternalRecord(tag, "${NfcShamirCodec.NDEF_DOMAIN}:${NfcShamirCodec.NDEF_TYPE}")
            }
            when (readRes) {
                is NfcTagHelper.ReadOutcome.Error -> onStatus(readRes.message, true)
                is NfcTagHelper.ReadOutcome.Success -> {
                    val parsed = try {
                        NfcShamirCodec.parseShareFrame(readRes.payload)
                    } finally {
                        readRes.wipe()
                    }
                    if (parsed.isFailure) {
                        onStatus(parsed.exceptionOrNull()?.message ?: "Shamir 分片解析失败", true)
                        return@launch
                    }
                    val header = parsed.getOrThrow()
                    if (header.appScope != expectedScope) {
                        header.wipe()
                        onStatus("卡片作用域不匹配（该卡属于 ${header.appScope.label}）", true)
                        return@launch
                    }
                    val first = collectedShares.firstOrNull()
                    if (first != null && (header.setId != first.setId || header.threshold != first.threshold)) {
                        header.wipe()
                        onStatus("分片批次不一致，请贴同一套卡片", true)
                        return@launch
                    }
                    if (collectedShares.any { it.shareIndex == header.shareIndex }) {
                        header.wipe()
                        onStatus("分片 #${header.shareIndex} 已读取，请换另一张卡", true)
                        return@launch
                    }
                    val updated = collectedShares + header
                    onSharesUpdated(updated)
                    if (updated.size < header.threshold) {
                        onStatus("已读取 ${updated.size}/${header.threshold} 张，请贴下一张分片卡", false)
                    } else {
                        when (val rec = withContext(Dispatchers.Default) {
                            NfcShamirCodec.reconstructSyncKey(updated, expectedScope, null)
                        }) {
                            is NfcShamirCodec.ReconstructResult.Success -> {
                                onKeyRecovered(rec.syncKeyChars)
                                onStatus("已从 Shamir 分片重构同步密钥，请点击下方按钮恢复", false)
                            }
                            is NfcShamirCodec.ReconstructResult.PassphraseRequired -> {
                                onNeedsPassphrase()
                                onStatus("已集齐门限分片，请输入 NFC 恢复口令", false)
                            }
                            is NfcShamirCodec.ReconstructResult.Failure -> onStatus(rec.reason, true)
                        }
                    }
                }
            }
        } finally {
            handlingTag.set(false)
        }
    }
}

@Composable
internal fun LockedZtbakRecoveryBody(
    selectedFileName: String?,
    hasZtbakText: Boolean,
    keyInput: String,
    showKey: Boolean,
    isBusy: Boolean,
    onPickFile: () -> Unit,
    onKeyInputChange: (String) -> Unit,
    onToggleShowKey: () -> Unit,
    onSubmit: () -> Unit
) {
    OutlinedButton(
        enabled = !isBusy,
        onClick = onPickFile,
        modifier = Modifier.fillMaxWidth()
    ) {
        Text(if (selectedFileName == null) "选择 .ztbak 加密备份文件" else "已选文件: $selectedFileName")
    }
    OutlinedTextField(
        value = keyInput,
        onValueChange = onKeyInputChange,
        label = { Text("输入备份同步密钥或独立口令（至少 6 位）") },
        enabled = !isBusy,
        singleLine = true,
        visualTransformation = if (showKey) VisualTransformation.None else PasswordVisualTransformation(),
        trailingIcon = {
            IconButton(onClick = onToggleShowKey) {
                Icon(if (showKey) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility, null)
            }
        },
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
        modifier = Modifier.fillMaxWidth()
    )
    Button(
        enabled = !isBusy && hasZtbakText && keyInput.trim().length >= 6,
        onClick = onSubmit,
        modifier = Modifier.fillMaxWidth()
    ) {
        if (isBusy) CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
        else Text("解密备份并解锁金库")
    }
}

@Composable
internal fun LockedCloudKeyRecoveryBody(
    keyInput: String,
    showKey: Boolean,
    isBusy: Boolean,
    onKeyInputChange: (String) -> Unit,
    onToggleShowKey: () -> Unit,
    onSubmit: () -> Unit
) {
    OutlinedTextField(
        value = keyInput,
        onValueChange = onKeyInputChange,
        label = { Text("输入已知同步主密钥（至少 12 位）") },
        enabled = !isBusy,
        singleLine = true,
        visualTransformation = if (showKey) VisualTransformation.None else PasswordVisualTransformation(),
        trailingIcon = {
            IconButton(onClick = onToggleShowKey) {
                Icon(if (showKey) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility, null)
            }
        },
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
        modifier = Modifier.fillMaxWidth()
    )
    Button(
        enabled = !isBusy && keyInput.trim().length >= 12,
        onClick = onSubmit,
        modifier = Modifier.fillMaxWidth()
    ) {
        if (isBusy) CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
        else Text("从云端校验拉取并重置本地金库")
    }
}

@Composable
internal fun LockedShamirRecoveryBody(
    context: Context,
    shamirNeedsPassphrase: Boolean,
    hasRecoveredKey: Boolean,
    shamirPassphrase: String,
    isBusy: Boolean,
    onPassphraseChange: (String) -> Unit,
    onUnlockShamirPassphrase: () -> Unit,
    onRecoverFromCloud: () -> Unit
) {
    val colors = LocalZeroTrustColors.current
    if (shamirNeedsPassphrase && !hasRecoveredKey) {
        OutlinedTextField(
            value = shamirPassphrase,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
            onValueChange = onPassphraseChange,
            label = { Text("输入 NFC Shamir 恢复口令") },
            singleLine = true,
            visualTransformation = PasswordVisualTransformation(),
            modifier = Modifier.fillMaxWidth()
        )
        Button(
            enabled = !isBusy && shamirPassphrase.length >= 6,
            onClick = onUnlockShamirPassphrase,
            modifier = Modifier.fillMaxWidth()
        ) { Text("解锁分片密钥") }
    } else if (hasRecoveredKey) {
        Button(
            enabled = !isBusy,
            onClick = onRecoverFromCloud,
            modifier = Modifier.fillMaxWidth()
        ) { Text("使用重构密钥从云端恢复") }
    } else {
        Text(
            text = if (NfcTagHelper.isNfcEnabled(context)) {
                "请依次将同一套 Shamir 备份卡贴近手机 NFC 感应区"
            } else {
                "请先开启系统 NFC 功能"
            },
            style = MaterialTheme.typography.bodySmall,
            color = colors.textSecondary
        )
    }
}
