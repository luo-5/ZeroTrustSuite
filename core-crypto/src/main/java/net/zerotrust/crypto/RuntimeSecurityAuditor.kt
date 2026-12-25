package net.zerotrust.crypto

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.view.WindowManager

enum class AuditSeverity {
    OK,
    INFO,
    WARNING,
    CRITICAL
}

data class SecurityAuditItem(
    val id: String,
    val title: String,
    val summary: String,
    val severity: AuditSeverity
)

/**
 * 统一的运行时安全基线审计引擎
 * 汇总硬件密钥隔离等级、防截屏/防覆盖窗口保护、系统云备份关闭状态、运行时防篡改以及同步密钥熵值评估。
 */
object RuntimeSecurityAuditor {

    fun findActivity(context: Context): Activity? {
        var current: Context? = context
        while (current is ContextWrapper) {
            if (current is Activity) return current
            current = current.baseContext
        }
        return null
    }

    internal fun resolveFlagSecure(hasFlagSecureOverride: Boolean?, windowFlags: Int?): Boolean {
        return hasFlagSecureOverride ?: ((windowFlags ?: 0) and WindowManager.LayoutParams.FLAG_SECURE != 0)
    }

    fun runAudit(
        context: Context,
        keyStoreManager: HardwareKeyStoreManager? = null,
        syncKeyChars: CharArray? = null,
        hasFlagSecureOverride: Boolean? = null
    ): List<SecurityAuditItem> {
        val items = mutableListOf<SecurityAuditItem>()

        // 1. Keystore 硬件安全等级 (StrongBox vs TEE vs Software)
        if (keyStoreManager != null) {
            val level = keyStoreManager.getKeySecurityLevel()
            items += when (level) {
                HardwareKeyStoreManager.SecurityLevel.STRONGBOX -> SecurityAuditItem(
                    id = "keystore_level",
                    title = "硬件密钥隔离等级",
                    summary = "StrongBox 独立安全芯片托管 (最高硬件级)",
                    severity = AuditSeverity.OK
                )
                HardwareKeyStoreManager.SecurityLevel.TEE -> SecurityAuditItem(
                    id = "keystore_level",
                    title = "硬件密钥隔离等级",
                    summary = "TEE 可信执行环境托管 (硬件隔离)",
                    severity = AuditSeverity.OK
                )
                HardwareKeyStoreManager.SecurityLevel.SOFTWARE -> SecurityAuditItem(
                    id = "keystore_level",
                    title = "硬件密钥隔离等级",
                    summary = "仅软件密钥库保护，设备缺少可用硬件安全芯片",
                    severity = AuditSeverity.WARNING
                )
                HardwareKeyStoreManager.SecurityLevel.UNKNOWN -> SecurityAuditItem(
                    id = "keystore_level",
                    title = "硬件密钥隔离等级",
                    summary = "密钥尚未初始化或系统未上报具体安全等级",
                    severity = AuditSeverity.INFO
                )
            }
        }

        // 2. FLAG_SECURE 防截屏/防录屏
        val windowFlags = findActivity(context)?.window?.attributes?.flags
        val hasFlagSecure = resolveFlagSecure(hasFlagSecureOverride, windowFlags)
        items += if (hasFlagSecure) {
            SecurityAuditItem(
                id = "flag_secure",
                title = "窗口防截屏保护 (FLAG_SECURE)",
                summary = "已实时激活，阻断截屏、录屏及最近任务缩略图缓存",
                severity = AuditSeverity.OK
            )
        } else {
            SecurityAuditItem(
                id = "flag_secure",
                title = "窗口防截屏保护 (FLAG_SECURE)",
                summary = "未检测到 FLAG_SECURE 标志或当前非 Activity 窗口上下文",
                severity = AuditSeverity.WARNING
            )
        }

        // 3. HIDE_OVERLAY_WINDOWS 防悬浮窗劫持 (API 31+)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            val granted = context.checkSelfPermission(android.Manifest.permission.HIDE_OVERLAY_WINDOWS) ==
                PackageManager.PERMISSION_GRANTED
            items += if (granted) {
                SecurityAuditItem(
                    id = "hide_overlay_windows",
                    title = "防悬浮窗劫持 (HIDE_OVERLAY_WINDOWS)",
                    summary = "API ${Build.VERSION.SDK_INT} 已授予权限并启用非系统覆盖层隐藏 + 遮挡触摸过滤",
                    severity = AuditSeverity.OK
                )
            } else {
                SecurityAuditItem(
                    id = "hide_overlay_windows",
                    title = "防悬浮窗劫持 (HIDE_OVERLAY_WINDOWS)",
                    summary = "缺少 HIDE_OVERLAY_WINDOWS 权限声明，当前仅依赖 filterTouchesWhenObscured",
                    severity = AuditSeverity.WARNING
                )
            }
        } else {
            items += SecurityAuditItem(
                id = "hide_overlay_windows",
                title = "防悬浮窗劫持",
                summary = "Android ${Build.VERSION.RELEASE} (低于 API 31)，已启用 filterTouchesWhenObscured 遮挡拦截",
                severity = AuditSeverity.INFO
            )
        }

        // 4. allowBackup=false 校验
        val allowBackupEnabled = try {
            (context.applicationInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP) != 0
        } catch (_: Exception) {
            false
        }
        items += if (!allowBackupEnabled) {
            SecurityAuditItem(
                id = "allow_backup",
                title = "系统自动备份隔离 (allowBackup=false)",
                summary = "已禁止 ADB / 云端自动提取应用私有目录",
                severity = AuditSeverity.OK
            )
        } else {
            SecurityAuditItem(
                id = "allow_backup",
                title = "系统自动备份隔离 (allowBackup=false)",
                summary = "检测到 allowBackup=true，存在私有存储被外部提取风险",
                severity = AuditSeverity.CRITICAL
            )
        }

        // 5. 运行时完整性探测 (RootAndTamperDetector)
        val tamperReport = RootAndTamperDetector.auditEnvironment(context)
        items += when (tamperReport.status) {
            RootAndTamperDetector.SecurityStatus.CLEAN -> SecurityAuditItem(
                id = "runtime_integrity",
                title = "运行时防篡改与注入检测",
                summary = "未检测到 Root、调试追踪 (TracerPid) 或 Frida/LSPosed 注入特征",
                severity = AuditSeverity.OK
            )
            RootAndTamperDetector.SecurityStatus.WARNING -> SecurityAuditItem(
                id = "runtime_integrity",
                title = "运行时防篡改与注入检测",
                summary = tamperReport.issues.joinToString("；").ifBlank { "运行在测试或虚拟环境中" },
                severity = AuditSeverity.WARNING
            )
            RootAndTamperDetector.SecurityStatus.COMPROMISED -> SecurityAuditItem(
                id = "runtime_integrity",
                title = "运行时防篡改与注入检测",
                summary = tamperReport.issues.joinToString("；").ifBlank { "检测到高风险篡改或 Root 环境" },
                severity = AuditSeverity.CRITICAL
            )
        }

        // 6. 同步密钥熵值评估 (SyncKeyStore.assessKeyEntropy)
        if (syncKeyChars != null) {
            val strength = SyncKeyStore.assessKeyEntropy(syncKeyChars)
            val severity = when (strength) {
                SyncKeyStore.KeyStrength.CRYPTO_GRADE,
                SyncKeyStore.KeyStrength.STRONG -> AuditSeverity.OK
                SyncKeyStore.KeyStrength.MODERATE -> AuditSeverity.INFO
                SyncKeyStore.KeyStrength.WEAK -> AuditSeverity.WARNING
            }
            items += SecurityAuditItem(
                id = "sync_key_entropy",
                title = "同步主密钥熵值强度",
                summary = "${strength.label}（评分 ${strength.scorePercent}%）",
                severity = severity
            )
        }

        return items
    }
}
