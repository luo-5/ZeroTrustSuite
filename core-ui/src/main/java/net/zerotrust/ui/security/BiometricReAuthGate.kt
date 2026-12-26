package net.zerotrust.ui.security

import android.content.Context
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import net.zerotrust.crypto.BiometricCryptoHelper

/**
 * 高危操作二次鉴权语义枚举（严禁由调用方传入敏感记事标题）
 */
enum class ReAuthAction(
    val promptTitle: String,
    val promptSubtitle: String
) {
    VIEW_OR_COPY_SYNC_KEY(
        promptTitle = "验证身份以查看或复制同步密钥",
        promptSubtitle = "同步密钥可解密全部云端与离线备份，请先完成身份验证"
    ),
    DISABLE_STARTUP_LOCK(
        promptTitle = "验证身份以关闭启动锁",
        promptSubtitle = "关闭后将不再于启动或后台恢复时验证身份"
    ),
    REPLACE_OR_ROTATE_SYNC_KEY(
        promptTitle = "验证身份以变更同步密钥",
        promptSubtitle = "替换或轮换同步密钥会影响既有云端快照的解密匹配"
    ),
    EXPORT_PLAIN_QR(
        promptTitle = "验证身份以导出明文二维码",
        promptSubtitle = "二维码包含高敏密钥材料，请确认周围环境安全"
    ),
    UNLOCK_PRIVATE_NOTE(
        promptTitle = "解锁私密记事",
        promptSubtitle = "请验证生物识别或设备安全凭据"
    ),
    SHARE_PRIVATE_NOTE(
        promptTitle = "验证身份以导出或分享私密便签",
        promptSubtitle = "导出私密内容前需完成二次身份确认"
    ),
    IMPORT_ENCRYPTED_NOTE(
        promptTitle = "验证身份以导入加密笔记文件",
        promptSubtitle = "请输入独立口令或完成身份核验"
    ),
    CHANGE_OR_CLEAR_PIN(
        promptTitle = "验证身份以管理安全 PIN 码",
        promptSubtitle = "修改或清除 PIN 码前需验证当前身份"
    ),
    TOGGLE_STRONG_BIOMETRIC(
        promptTitle = "验证强生物识别硬件绑定",
        promptSubtitle = "请使用设备强生物识别完成硬件密钥认证"
    ),
    RESTORE_OVERWRITE_SYNC_KEY(
        promptTitle = "验证身份以覆盖本机同步密钥",
        promptSubtitle = "此操作将使用还原出的同步密钥替换当前密钥"
    ),
    RESET_CORRUPT_VAULT(
        promptTitle = "验证身份以重置损坏金库",
        promptSubtitle = "确认已完成故障排查并允许重置本地金库句柄"
    ),
    ENABLE_AUTO_SYNC(
        promptTitle = "验证身份以更改自动同步设置",
        promptSubtitle = "应用将在前台解锁时与当前节点自动合并和上传加密金库"
    ),
    EXPORT_EMERGENCY_KIT(
        promptTitle = "验证身份以导出纸质应急恢复单",
        promptSubtitle = "PDF 包含完整同步密钥，只应保存在可信的离线位置"
    ),
    EXPORT_ENCRYPTED_BACKUP(
        promptTitle = "验证身份以导出加密备份",
        promptSubtitle = "导出金库备份或冷备数据前需完成二次身份核验"
    ),
    REVEAL_CONFLICT_SECRETS(
        promptTitle = "验证身份以查看冲突明文对比",
        promptSubtitle = "展开查看完整密钥或动态码前需完成二次身份核验"
    ),
    WEAKEN_LOCK_TIMEOUT(
        promptTitle = "验证身份以放宽自动锁定超时",
        promptSubtitle = "延长后台自动锁定时间会降低离手保护强度，请先验证身份"
    ),
    RESTORE_VAULT(
        promptTitle = "验证身份以恢复金库",
        promptSubtitle = "恢复或合并可能覆盖本机数据，请先完成身份验证"
    ),
    CHANGE_NOTE_EXPIRY(
        promptTitle = "验证身份以更改定时销毁设置",
        promptSubtitle = "到期记事将永久移除，不进入回收站。已导出的副本不会自动清除"
    ),
    PERMANENT_DELETE(
        promptTitle = "验证身份以永久删除",
        promptSubtitle = "此操作不可撤销，请确认后继续"
    ),
    EXPORT_PLAIN_URIS(
        promptTitle = "验证身份以导出明文令牌",
        promptSubtitle = "URI 列表包含生成验证码的全部密钥"
    ),
    EXPORT_PLAIN_NOTE(
        promptTitle = "验证身份以导出或分享明文记事",
        promptSubtitle = "导出后内容不再受金库保护"
    ),
    MODIFY_RELAY_CONFIG(
        promptTitle = "验证身份以修改同步中继配置",
        promptSubtitle = "变更中继服务器地址或准入密钥前需完成二次身份核验"
    )
}

object BiometricReAuthGate {

    fun canUseBiometricOrCredential(context: Context): Boolean {
        return BiometricCryptoHelper.isBiometricAvailable(context)
    }

    fun canUseStrongBiometricOnly(context: Context): Boolean {
        val manager = BiometricManager.from(context)
        return manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS
    }

    fun promptReAuth(
        activity: FragmentActivity,
        action: ReAuthAction,
        onSuccess: () -> Unit,
        onFallbackToPin: (() -> Unit)? = null,
        onError: (String) -> Unit = {},
        onCancel: () -> Unit = {}
    ) {
        if (!canUseBiometricOrCredential(activity)) {
            if (onFallbackToPin != null) {
                onFallbackToPin()
            } else {
                onError("当前设备未启用生物识别或锁屏凭据")
            }
            return
        }

        BiometricCryptoHelper.promptBiometric(
            activity = activity,
            title = action.promptTitle,
            subtitle = action.promptSubtitle,
            onSuccess = onSuccess,
            onCancel = onCancel,
            onError = { err ->
                if (onFallbackToPin != null) {
                    onFallbackToPin()
                } else {
                    onError(err)
                }
            }
        )
    }

    fun promptCryptoBiometric(
        activity: FragmentActivity,
        action: ReAuthAction,
        cryptoObject: BiometricPrompt.CryptoObject,
        negativeButtonText: String = "取消",
        onSuccess: (BiometricPrompt.CryptoObject?) -> Unit,
        onError: (Int, String) -> Unit,
        onCancel: () -> Unit = {}
    ) {
        val executor = ContextCompat.getMainExecutor(activity)
        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle(action.promptTitle)
            .setSubtitle(action.promptSubtitle)
            .setNegativeButtonText(negativeButtonText)
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()

        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    super.onAuthenticationSucceeded(result)
                    onSuccess(result.cryptoObject)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    super.onAuthenticationError(errorCode, errString)
                    val cancelled = errorCode == BiometricPrompt.ERROR_USER_CANCELED ||
                        errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON ||
                        errorCode == BiometricPrompt.ERROR_CANCELED
                    if (cancelled) {
                        onCancel()
                    } else {
                        onError(errorCode, errString.toString())
                    }
                }
            }
        )
        prompt.authenticate(promptInfo, cryptoObject)
    }
}
