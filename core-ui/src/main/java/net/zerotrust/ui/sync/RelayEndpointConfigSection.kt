package net.zerotrust.ui.sync

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Dns
import androidx.compose.material.icons.rounded.Visibility
import androidx.compose.material.icons.rounded.VisibilityOff
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import net.zerotrust.sync.RelayAdmissionStatus
import net.zerotrust.sync.RelayProbeResult
import net.zerotrust.sync.RelayProfile
import net.zerotrust.sync.RelayProfileStore
import net.zerotrust.sync.RelayProfiles
import net.zerotrust.ui.components.HardenSensitiveWindow
import net.zerotrust.ui.security.ReAuthAction
import net.zerotrust.ui.theme.LocalZeroTrustColors

@Composable
internal fun RelayEndpointConfigSection(
    store: RelayProfileStore,
    isBusy: Boolean,
    onRequestReAuth: (ReAuthAction, () -> Unit) -> Unit,
    onChanged: () -> Unit
) {
    HardenSensitiveWindow()
    val colors = LocalZeroTrustColors.current
    val scope = rememberCoroutineScope()
    val initial = remember(store) { runCatching { store.profiles() }.getOrNull() }
    if (initial == null) {
        Text("无法读取节点配置，已暂停同步。请先检查设备存储。", color = colors.danger)
        return
    }
    var profiles by remember(store) { mutableStateOf(initial) }
    var selected by remember(store) { mutableStateOf<RelayProfile?>(initial.active) }
    var label by remember(store) { mutableStateOf(initial.active.label) }
    var url by remember(store) { mutableStateOf(initial.active.baseUrl) }
    var relayKeyInput by remember { mutableStateOf("") }
    var visible by remember { mutableStateOf(false) }
    var working by remember { mutableStateOf(false) }
    var feedback by remember { mutableStateOf("") }
    var error by remember { mutableStateOf(false) }
    val enabled = !isBusy && !working
    val current = selected
    val unchangedUrl = current != null && url.trim().trimEnd('/') == current.baseUrl
    val storedKey = unchangedUrl && current?.hasAdmissionKey == true

    fun select(item: RelayProfile?) {
        selected = item
        label = item?.label.orEmpty()
        url = item?.baseUrl.orEmpty()
        relayKeyInput = ""
        visible = false
        feedback = ""
    }

    fun modify(message: String, change: () -> RelayProfiles) {
        onRequestReAuth(ReAuthAction.MODIFY_RELAY_CONFIG) {
            scope.launch {
                working = true
                try {
                    val saved = withContext(Dispatchers.IO) { change() }
                    profiles = saved
                    select(saved.active)
                    feedback = message
                    error = false
                    onChanged()
                } catch (cancel: CancellationException) {
                    throw cancel
                } catch (_: Exception) {
                    feedback = "保存失败，请检查 HTTPS 地址、重复节点、准入密钥或设备存储"
                    error = true
                } finally {
                    relayKeyInput = ""
                    visible = false
                    working = false
                }
            }
        }
    }

    DisposableEffect(Unit) { onDispose { relayKeyInput = "" } }
    Text(
        "中继节点 · 正在使用 ${profiles.active.label}",
        style = MaterialTheme.typography.titleSmall, color = colors.textPrimary
    )
    Row(
        Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()),
        horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically
    ) {
        profiles.entries.forEach { entry ->
            FilterChip(
                selected = current?.id == entry.id, enabled = enabled,
                onClick = { select(entry) }, label = { Text(entry.label) }
            )
        }
        if (profiles.entries.size < RelayProfileStore.MAX_PROFILES) {
            FilterChip(selected = current == null, enabled = enabled, onClick = { select(null) }, label = { Text("新增节点") })
        }
    }
    OutlinedTextField(
        value = label, onValueChange = { label = it.take(32) },
        label = { Text("节点名称") }, singleLine = true, enabled = enabled, modifier = Modifier.fillMaxWidth()
    )
    OutlinedTextField(
        value = url, onValueChange = {
            url = it.take(2048)
            relayKeyInput = ""
            feedback = ""
        },
        label = { Text("HTTPS 同步接口") },
        leadingIcon = { Icon(Icons.Rounded.Dns, contentDescription = null) },
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false),
        singleLine = true, enabled = enabled, modifier = Modifier.fillMaxWidth()
    )
    OutlinedTextField(
        value = relayKeyInput,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
        onValueChange = { relayKeyInput = it; feedback = "" },
        label = { Text(if (storedKey) "已配置准入密钥，留空保留" else "准入密钥（可选）") },
        enabled = enabled, singleLine = true,
        visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
        trailingIcon = {
            IconButton(onClick = { visible = !visible }, enabled = enabled) {
                Icon(if (visible) Icons.Rounded.VisibilityOff else Icons.Rounded.Visibility,
                    contentDescription = if (visible) "隐藏密钥" else "显示密钥")
            }
        },
        modifier = Modifier.fillMaxWidth()
    )
    if (!unchangedUrl && current?.hasAdmissionKey == true) {
        Text("地址已修改，原准入密钥不会随地址转移。", style = MaterialTheme.typography.bodySmall)
    }
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
        TextButton(
            enabled = enabled,
            onClick = {
                url = store.namespace.defaultBaseUrl
                relayKeyInput = ""
                error = false
                feedback = "保存节点后生效"
            }
        ) { Text("填入默认地址") }
        if (current != null && storedKey) {
            TextButton(
                enabled = enabled,
                onClick = {
                    modify("已清除准入密钥") { store.save(current.id, current.label, current.baseUrl, clearKey = true) }
                }
            ) { Text("清除准入密钥") }
        }
    }
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
        FilledTonalButton(
            enabled = enabled && url.isNotBlank(),
            onClick = {
                scope.launch {
                    working = true
                    feedback = "正在测试连接…"
                    error = false
                    val key = relayKeyInput.trim().takeIf { it.isNotEmpty() }?.toCharArray()
                    try {
                        val result = withContext(Dispatchers.IO) { store.probe(url, current?.id, key) }
                        feedback = result.description()
                        error = !result.reachable || result.serverVersion == null ||
                            result.admissionStatus in setOf(RelayAdmissionStatus.REJECTED, RelayAdmissionStatus.REQUIRED)
                    } catch (cancel: CancellationException) {
                        throw cancel
                    } catch (_: Exception) {
                        feedback = "测试失败，请检查准入密钥和节点配置"
                        error = true
                    } finally {
                        key?.fill('\u0000')
                        working = false
                    }
                }
            }
        ) { Text("测试连接") }
        Button(
            enabled = enabled && url.isNotBlank() && label.isNotBlank(),
            onClick = {
                modify(if (current == null) "已新增节点，选择后可切换" else "节点设置已保存") {
                    val key = relayKeyInput.takeIf { it.isNotBlank() }?.toCharArray()
                    try { store.save(current?.id, label, url, key) } finally { key?.fill('\u0000') }
                }
            }
        ) { Text("保存节点") }
    }
    if (current != null && current.id != profiles.activeId) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            TextButton(enabled = enabled, onClick = {
                modify("已删除备用节点") { store.delete(current.id) }
            }) { Text("删除节点", color = colors.danger) }
            FilledTonalButton(
                enabled = enabled && unchangedUrl && label == current.label && relayKeyInput.isBlank(),
                onClick = { modify("已切换至 ${current.label}") { store.activate(current.id) } }
            ) { Text("切换到此节点") }
        }
    }
    if (feedback.isNotBlank()) {
        Text(feedback, color = if (error) colors.danger else colors.primary, style = MaterialTheme.typography.bodySmall)
    }
}

private fun RelayProbeResult.description(): String = buildString {
    append(message).append(" · ").append(latencyMs).append(" ms")
    if (serverVersion != null) append("\n服务端 v$serverVersion · 保留 $maxVersions 个版本")
    append("\n").append(if (httpsVerified) "TLS 已验证" else "TLS 未验证")
    if (httpsVerified) append(if (spkiPinConfigured) " · 已配置 SPKI 固定" else " · 系统信任链")
    append(" · ").append(admissionStatus.label)
}
