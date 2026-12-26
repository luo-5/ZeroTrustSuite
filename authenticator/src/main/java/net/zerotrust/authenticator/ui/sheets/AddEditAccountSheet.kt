package net.zerotrust.authenticator.ui.sheets

import net.zerotrust.ui.components.HardenSensitiveWindow
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material.icons.rounded.ExpandMore
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import net.zerotrust.authenticator.OtpType
import net.zerotrust.authenticator.OtpUriParser
import net.zerotrust.authenticator.TotpAccount
import net.zerotrust.crypto.Base32Codec
import net.zerotrust.ui.theme.LocalZeroTrustColors
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun AddOrEditAccountSheet(
    editingAccount: TotpAccount?,
    onSave: (TotpAccount) -> Unit,
    onDismiss: () -> Unit
) {
    val colors = LocalZeroTrustColors.current
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val isEdit = editingAccount != null

    var issuer by remember(editingAccount) { mutableStateOf(editingAccount?.issuer ?: "") }
    var accountName by remember(editingAccount) { mutableStateOf(editingAccount?.name ?: "") }
    var tagText by remember(editingAccount) { mutableStateOf(editingAccount?.tags?.joinToString("，").orEmpty()) }
    var secretKey by remember(editingAccount) { mutableStateOf("") }
    var showAdvanced by remember { mutableStateOf(false) }

    var otpType by remember(editingAccount) { mutableStateOf(editingAccount?.otpType ?: OtpType.TOTP) }
    var counterText by remember(editingAccount) { mutableStateOf((editingAccount?.counter ?: 0L).toString()) }
    var digits by remember(editingAccount) { mutableIntStateOf(editingAccount?.digits ?: 6) }
    var period by remember(editingAccount) { mutableIntStateOf(editingAccount?.period ?: 30) }
    var algorithm by remember(editingAccount) { mutableStateOf(editingAccount?.algorithm ?: "HmacSHA1") }
    var errorMessage by remember { mutableStateOf<String?>(null) }

    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = colors.surface
    ) {
        HardenSensitiveWindow()
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .imePadding()
                .padding(horizontal = 20.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = if (isEdit) "编辑账号信息" else "手动添加两步验证账号",
                style = MaterialTheme.typography.titleLarge,
                color = colors.textPrimary
            )

            OutlinedTextField(
                value = issuer,
                onValueChange = { issuer = it; errorMessage = null },
                label = { Text("服务商名称 (例如 GitHub)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )

            OutlinedTextField(
                value = accountName,
                onValueChange = { accountName = it; errorMessage = null },
                label = { Text("账号备注名 (例如 alice@example.com)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )

            OutlinedTextField(
                value = tagText,
                onValueChange = { tagText = it; errorMessage = null },
                label = { Text("标签（可选，多个标签用逗号分隔）") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )

            if (!isEdit) {
                OutlinedTextField(
                    value = secretKey,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
                    visualTransformation = PasswordVisualTransformation(),
                    onValueChange = { secretKey = it; errorMessage = null },
                    label = { Text("设置密钥 (Base32 或 otpauth://)") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )

                TextButton(
                    onClick = { showAdvanced = !showAdvanced },
                    modifier = Modifier.align(Alignment.End)
                ) {
                    Text(if (showAdvanced) "收起高级参数" else "展开高级参数")
                    Icon(
                        imageVector = if (showAdvanced) Icons.Rounded.ExpandLess else Icons.Rounded.ExpandMore,
                        contentDescription = null
                    )
                }

                AnimatedVisibility(visible = showAdvanced) {
                    Column(
                        modifier = Modifier.fillMaxWidth(),
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text("类型", style = MaterialTheme.typography.labelLarge, color = colors.textSecondary)
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                FilterChip(
                                    selected = otpType == OtpType.TOTP,
                                    onClick = { otpType = OtpType.TOTP },
                                    label = { Text("TOTP") }
                                )
                                FilterChip(
                                    selected = otpType == OtpType.HOTP,
                                    onClick = { otpType = OtpType.HOTP },
                                    label = { Text("HOTP") }
                                )
                            }
                        }

                        if (otpType == OtpType.HOTP) {
                            OutlinedTextField(
                                value = counterText,
                                onValueChange = { counterText = it.filter { ch -> ch.isDigit() } },
                                label = { Text("初始计数器 (Counter)") },
                                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth()
                            )
                        } else {
                            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                listOf(15, 30, 60).forEach { p ->
                                    FilterChip(
                                        selected = period == p,
                                        onClick = { period = p },
                                        label = { Text("${p}s 周期") }
                                    )
                                }
                            }
                        }

                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            listOf(6, 8).forEach { d ->
                                FilterChip(
                                    selected = digits == d,
                                    onClick = { digits = d },
                                    label = { Text("${d}位") }
                                )
                            }
                            listOf(
                                "HmacSHA1" to "SHA1",
                                "HmacSHA256" to "SHA256",
                                "HmacSHA512" to "SHA512"
                            ).forEach { (algo, label) ->
                                FilterChip(
                                    selected = algorithm == algo,
                                    onClick = { algorithm = algo },
                                    label = { Text(label) }
                                )
                            }
                        }
                    }
                }
            } else if (editingAccount?.otpType == OtpType.HOTP) {
                OutlinedTextField(
                    value = counterText,
                    onValueChange = { counterText = it.filter { ch -> ch.isDigit() } },
                    label = { Text("当前计数器 (Counter)") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            }

            if (!errorMessage.isNullOrBlank()) {
                Text(
                    text = errorMessage!!,
                    style = MaterialTheme.typography.bodySmall,
                    color = colors.danger
                )
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                OutlinedButton(
                    onClick = onDismiss,
                    modifier = Modifier.weight(1f)
                ) {
                    Text("取消")
                }
                Button(
                    onClick = {
                        val tags = net.zerotrust.authenticator.AccountPolicy.parseTags(tagText)
                        if (tags.any { it.length > 24 }) {
                            errorMessage = "每个标签最多 24 个字符"
                            return@Button
                        }
                        if (editingAccount != null) {
                            onSave(
                                editingAccount.copy(
                                    issuer = issuer.trim().ifBlank { "未命名服务" },
                                    tags = tags,
                                    name = accountName.trim().ifBlank { "默认账号" },
                                    counter = if (editingAccount.otpType == OtpType.HOTP) {
                                        counterText.toLongOrNull()?.coerceAtLeast(0L) ?: editingAccount.counter
                                    } else {
                                        editingAccount.counter
                                    }
                                )
                            )
                            return@Button
                        }

                        val rawSecretInput = secretKey.trim()
                        if (rawSecretInput.lowercase(Locale.US).startsWith("otpauth://")) {
                            val parsed = OtpUriParser.parse(rawSecretInput)
                            if (parsed != null) {
                                onSave(
                                    parsed.copy(
                                        issuer = issuer.trim().ifBlank { parsed.issuer },
                                        tags = tags,
                                        name = accountName.trim().ifBlank { parsed.name }
                                    )
                                )
                                return@Button
                            }
                        }

                        val cleanSecret = rawSecretInput
                            .replace(" ", "")
                            .replace("-", "")
                            .trimEnd('=')
                            .uppercase(Locale.US)
                        if (cleanSecret.isEmpty()) {
                            errorMessage = "密钥不能为空"
                            return@Button
                        }
                        val valid = try {
                            net.zerotrust.crypto.SecureBytes.use(Base32Codec.decode(cleanSecret)) { it.isNotEmpty() }
                        } catch (_: Exception) {
                            errorMessage = "密钥格式不正确，请输入合法 Base32 字符"
                            return@Button
                        }
                        if (!valid) {
                            errorMessage = "密钥长度无效"
                            return@Button
                        }

                        onSave(
                            TotpAccount(
                                issuer = issuer.trim().ifBlank { "自定义" },
                                name = accountName.trim().ifBlank { "默认账号" },
                                secretKey = cleanSecret,
                                tags = tags,
                                digits = digits,
                                period = period,
                                algorithm = algorithm,
                                otpType = otpType,
                                counter = counterText.toLongOrNull()?.coerceAtLeast(0L) ?: 0L
                            )
                        )
                    },
                    modifier = Modifier.weight(1f)
                ) {
                    Text(if (isEdit) "保存修改" else "添加账号")
                }
            }
            Spacer(modifier = Modifier.height(10.dp))
        }
    }
}
