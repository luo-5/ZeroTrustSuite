package net.zerotrust.crypto

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Debug
import java.io.File
import java.security.MessageDigest
import java.util.Locale

/**
 * 零信任运行时环境自检与篡改探测器 (Runtime Security & Anti-Tamper Engine)
 * 检测设备是否处于不安全的越狱/Root、Frida/Xposed/LSPosed/Magisk 注入、调试追踪挂载、可调试构建或沙盒穿透状态，
 * 并提供应用签名证书 SHA-256 指纹提取能力。
 */
object RootAndTamperDetector {

    enum class SecurityStatus {
        CLEAN,
        WARNING,
        COMPROMISED
    }

    data class AuditReport(
        val status: SecurityStatus,
        val issues: List<String>,
        val isDebuggerAttached: Boolean,
        val isRootSuspected: Boolean,
        val isEmulatorSuspected: Boolean,
        val isInstrumentationSuspected: Boolean = false,
        val isDebuggableApp: Boolean = false,
        val tracerPid: Int = 0
    )

    private val TRACER_PID_REGEX = Regex("""(?m)^TracerPid:\s*(\d+)""")

    private val INSTRUMENTATION_MARKERS = arrayOf(
        "frida",
        "lsposed",
        "edxposed",
        "xposed",
        "substrate"
    )

    private val SU_PATHS = arrayOf(
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/system/sd/xbin/su",
        "/system/bin/failsafe/su",
        "/data/local/xbin/su",
        "/data/local/bin/su",
        "/data/local/su",
        "/su/bin/su"
    )

    private val SUSPICIOUS_PACKAGES = arrayOf(
        "com.topjohnwu.magisk",
        "io.github.vvb2060.magisk",
        "me.weishu.kernelsu",
        "eu.chainfire.supersu",
        "com.koushikdutta.superuser",
        "de.robv.android.xposed.installer",
        "com.saurik.substrate",
        "org.meowcat.edxposed.manager",
        "org.lsposed.manager"
    )

    fun auditEnvironment(context: Context? = null): AuditReport {
        val issues = mutableListOf<String>()

        // 1. 调试状态与 ptrace TracerPid 检测 (Anti-Debugging)
        val tracerPid = readTracerPid()
        val isDebuggerAttached = Debug.isDebuggerConnected() ||
            Debug.waitingForDebugger() ||
            tracerPid > 0
        if (Debug.isDebuggerConnected() || Debug.waitingForDebugger()) {
            issues.add("检测到调试器活动挂载 (Active Debugger Attached)")
        }
        if (tracerPid > 0) {
            issues.add("检测到外部进程追踪挂载 (TracerPid=$tracerPid)")
        }

        // 2. /proc/self/maps 动态注入/Hook 框架内存映射扫描
        val instrumentationHits = scanSelfMapsForInstrumentation()
        val isInstrumentationSuspected = instrumentationHits.isNotEmpty()
        if (isInstrumentationSuspected) {
            issues.add("检测到运行时 Hook/注入框架内存映射: ${instrumentationHits.joinToString(", ")}")
        }

        // 3. su 二进制文件检查
        var foundSu = false
        for (path in SU_PATHS) {
            try {
                if (File(path).exists()) {
                    foundSu = true
                    issues.add("发现 Root 核心二进制: $path")
                }
            } catch (_: Exception) {
            }
        }

        // 4. 可疑提权/Hook 管理器包名检测 & ApplicationInfo.FLAG_DEBUGGABLE 检查
        var isDebuggableApp = false
        if (context != null) {
            val pm = context.packageManager
            for (pkg in SUSPICIOUS_PACKAGES) {
                if (isPackageInstalled(pm, pkg)) {
                    foundSu = true
                    issues.add("检测到提权或 Hook 框架组件: $pkg")
                }
            }
            try {
                isDebuggableApp = (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0
                if (isDebuggableApp) {
                    issues.add("当前安装包启用了可调试标志 (FLAG_DEBUGGABLE)")
                }
            } catch (_: Exception) {
            }
        }

        // 5. 构建标识 (Build Tags) 检测
        val buildTags = Build.TAGS
        if (buildTags != null && buildTags.contains("test-keys")) {
            issues.add("系统构建标识包含非正式证书 (test-keys)")
            foundSu = true
        }

        // 6. 模拟器特征检测 (Anti-Emulator)
        val isEmulator = Build.FINGERPRINT.startsWith("generic") ||
            Build.FINGERPRINT.startsWith("unknown") ||
            Build.MODEL.contains("google_sdk") ||
            Build.MODEL.contains("Emulator") ||
            Build.MODEL.contains("Android SDK built for x86") ||
            Build.HARDWARE.contains("goldfish") ||
            Build.HARDWARE.contains("ranchu")

        if (isEmulator) {
            issues.add("当前运行在模拟器或虚拟沙箱环境中")
        }

        val status = when {
            foundSu || isDebuggerAttached || isInstrumentationSuspected -> SecurityStatus.COMPROMISED
            isEmulator || isDebuggableApp || issues.isNotEmpty() -> SecurityStatus.WARNING
            else -> SecurityStatus.CLEAN
        }

        return AuditReport(
            status = status,
            issues = issues,
            isDebuggerAttached = isDebuggerAttached,
            isRootSuspected = foundSu,
            isEmulatorSuspected = isEmulator,
            isInstrumentationSuspected = isInstrumentationSuspected,
            isDebuggableApp = isDebuggableApp,
            tracerPid = tracerPid
        )
    }

    /**
     * 解析 /proc/self/status 内容中的 TracerPid 数值（纯函数，便于单元测试）
     */
    fun parseTracerPid(procStatusContent: String): Int {
        val match = TRACER_PID_REGEX.find(procStatusContent) ?: return 0
        return match.groupValues[1].toIntOrNull() ?: 0
    }

    /**
     * 扫描 /proc/self/maps 内容中的常见 Hook/注入框架特征关键字（纯函数，便于单元测试）
     */
    fun scanMapsForInstrumentation(mapsContent: String): List<String> {
        if (mapsContent.isEmpty()) return emptyList()
        val lower = mapsContent.lowercase(Locale.US)
        val hits = mutableListOf<String>()
        for (marker in INSTRUMENTATION_MARKERS) {
            if (lower.contains(marker)) {
                hits.add(marker)
            }
        }
        return hits
    }

    /**
     * 提取当前应用所有 APK 签名证书的 SHA-256 指纹（冒号分隔大写十六进制）
     */
    fun getSigningCertSha256Fingerprints(context: Context): List<String> {
        return try {
            val pm = context.packageManager
            val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val pkgInfo = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getPackageInfo(
                        context.packageName,
                        PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong())
                    )
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
                }
                val signingInfo = pkgInfo.signingInfo ?: return emptyList()
                if (signingInfo.hasMultipleSigners()) {
                    signingInfo.apkContentsSigners
                } else {
                    signingInfo.signingCertificateHistory
                }
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNATURES).signatures
            } ?: return emptyList()

            val md = MessageDigest.getInstance("SHA-256")
            signatures.map { sig ->
                md.digest(sig.toByteArray()).joinToString(":") { "%02X".format(it) }
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun getPrimarySigningCertSha256(context: Context): String? {
        return getSigningCertSha256Fingerprints(context).firstOrNull()
    }

    private fun readTracerPid(): Int {
        return try {
            val file = File("/proc/self/status")
            if (!file.exists()) return 0
            parseTracerPid(file.readText(Charsets.UTF_8))
        } catch (_: Exception) {
            0
        }
    }

    private fun scanSelfMapsForInstrumentation(): List<String> {
        return try {
            val file = File("/proc/self/maps")
            if (!file.exists()) return emptyList()
            val hits = LinkedHashSet<String>()
            file.useLines { lines ->
                for (line in lines) {
                    val lower = line.lowercase(Locale.US)
                    for (marker in INSTRUMENTATION_MARKERS) {
                        if (lower.contains(marker)) {
                            hits.add(marker)
                        }
                    }
                }
            }
            hits.toList()
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun isPackageInstalled(pm: PackageManager, packageName: String): Boolean {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(packageName, PackageManager.PackageInfoFlags.of(0))
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(packageName, 0)
            }
            true
        } catch (_: Exception) {
            false
        }
    }
}
