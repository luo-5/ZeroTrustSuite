# ZeroTrustSuite v3.0.1 全量重构、安全硬化与真机优化验收报告

> 交付版本：`v3.0.1 (versionCode = 4)` | 分支：`main` | 验收日期：2026-12-25

---

## 1. 重构总览与核心指标

本次重构将原有三模块单体结构拆解并重塑为五模块高内聚架构（`:core-crypto`、`:core-sync`、`:core-ui`、`:authenticator`、`:secure-notes`），并同步完成盲存储中继 `server/tokyo_sync_relay.py` v4.1 硬化与真机渲染性能优化。

| 指标项 | 实测结果 | 门禁要求 |
| --- | --- | --- |
| Android 模块总数 | 5 个（`:core-crypto` / `:core-sync` / `:core-ui` / `:authenticator` / `:secure-notes`） | 5 模块高内聚 |
| Kotlin 源码文件总数 | **185** 个 | — |
| 单 `.kt` 文件最大行数 | **414** 行（`NotesVaultDiskStore.kt`），**0** 个文件超限 | 全部 `<= 420` 行 |
| Kotlin 编译警告 | **0** 条 | 0 警告 |
| UI 模块 Emoji 残留 | `:core-ui` / `:authenticator` / `:secure-notes` 均为 **0** | 零 Emoji（纯矢量图标） |
| Android JVM 单元测试 | **150** 项测试（35 个测试套件）：**0** 失败、**0** 错误、**0** 跳过 | 100% 通过 |
| Python 中继单元测试 | **17** 项测试（`Ran 17 tests OK`） | 100% 通过 |
| Release R8 APK 产物 | `authenticator-release.apk` / `secure-notes-release.apk` | Release 打包通过 |

### 各模块源码与测试明细

| 模块 | `.kt` 文件数 | 测试套件 | 通过 / 失败 / 错误 / 跳过 |
| --- | ---: | ---: | --- |
| `:core-crypto` | 36 | 9 | 36 / 0 / 0 / 0 |
| `:core-sync` | 14 | 4 | 19 / 0 / 0 / 0 |
| `:core-ui` | 35 | 2 | 8 / 0 / 0 / 0 |
| `:authenticator` | 50 | 12 | 49 / 0 / 0 / 0 |
| `:secure-notes` | 50 | 8 | 38 / 0 / 0 / 0 |
| **Android 合计** | **185** | **35** | **150 / 0 / 0 / 0** |

---

## 2. 演进里程碑

| 阶段 | 主要完成内容 |
| --- | --- |
| Wave 0 | 建立 V1/V2 全格式黄金兼容测试向量与 LF 行尾规范 |
| Wave 1 | 构建 `:core-crypto` Keystore V2 (`*_v2`)、`SecureBytes`、`PinAttemptLimiter`、NFC 加固与强生物识别密钥引擎 |
| Wave 2 | 构建 `:core-sync` `ZeroTrustEnvelopeV3`、防回滚状态存储、可配置 SPKI 证书固定与盲中继 v4 升级 |
| Wave 3 | 构建 `:core-ui` 统一 M3 主题与共享锁定屏、安全中心、同步中心、版本选择器与 NFC 界面 |
| Wave 4 | 完成 `:authenticator` 方案 A 极简重构、状态机收敛与同步管线接入 |
| Wave 5 | 完成 `:secure-notes` 拆解、隐私侧信道收口并移除旧版中继客户端 |
| Wave 6 | 完成跨端独立红队安全审计 P0/P1/P2 全量闭环与盲中继 v4.1 Keep-Alive 请求边界修复 |
| v3.0.1 | 真机实测渲染性能优化（重组隔离、后台/锁屏停表、审计异步化）、双端布局与交互修复、预测返回原生支持、`local.properties` 配置注入脱敏 |

---

## 3. 安全深度硬化与红队审计闭环

### 3.1 核心密码学与本地存储（`:core-crypto` & `:core-sync`）
- **Keystore V2 与 Fail-Closed 保护**：`SyncKeyStore` 在硬件密钥或解密异常时抛出 `SyncKeyUnavailableException` 拒绝静默降级；`KeystoreBlobStore` 使用 `createTempFile` 原子替换并写入 `.migrated_to_v2` 标记防止并发重复迁移。
- **PIN 退避与强生物识别绑定**：`PinAttemptLimiter` 改为原子提交防多实例/并发旁路；`AuthBoundKeyManager` 与 `BiometricCryptoHelper` 严格校验 Strong Biometric，强制开启启动锁并提供 `clearVaultErrorAndReset()` 同步清除强生物识别绑定避免死锁。
- **内存与传输边界**：`AeadCipher` 拒绝全零 AES-256 密钥；引入 `WipeableByteArrayOutputStream` 与 `WindowHardener`；`RollbackStateStore` 禁止历史水位回退并校验 `prevCipherHash` 链；`LegacyEnvelopeDecoder` 隔离外层不可信墓碑字段；`RelayApiClient` 收敛异常日志与错误脱敏。
- **构建期配置注入与证书固定**：通过 `core-sync/build.gradle.kts` 从本地 `local.properties`、环境变量或 Gradle 属性动态注入默认中继域名与 CA SPKI Pin，按 Debug/Release 变体自动生成 `network_security_config.xml`（正式版禁用全部明文 HTTP）。

### 3.2 应用端状态机、渲染性能与 UI 侧信道（`:core-ui` / `:authenticator` / `:secure-notes`）
- **彻底封堵锁屏绕过漏洞**：移除锁定态打开恢复中心直接解锁路径，统一由 `ZeroTrustLockScreen` + `ZeroTrustLockedRecoverySheet` 经实校验 PIN 退避限流、`.ztbak` 解密或云端同步密钥恢复后原子解锁并重写金库。
- **敏感视图与弹窗防截屏加固**：锁定屏、二维码导出（含 `Bitmap.recycle()`）、NFC 读写页、冲突密钥对比、记事本全部敏感 `AlertDialog` 均于自身窗口调用 `HardenSensitiveWindow()`；口令/密码输入框禁用输入法自动纠错并补齐明文切换；待导出 SAF 负载绑定 ViewModel 生命周期并在上锁或销毁时物理抹零。
- **渲染与真机体验优化（v3.0.1）**：验证器倒计时重组下沉至底部叶节点且在后台/锁屏/二级页面自动停表；主题色板与 `ColorScheme` 记忆化缓存，状态栏对比度迁移至 `LaunchedEffect`；安全基线审计与 NFC 密钥探测迁移至 `Dispatchers.IO`；双端开启 `android:enableOnBackInvokedCallback="true"`；修复导出重复弹窗、双倍状态栏边距、NFC 切换栏重叠与手势导航条避让。

---

## 4. 盲存储中继服务端 v4.1 硬化要点

- **HTTP/1.1 Keep-Alive 边界隔离**：`handle_one_request()` 每次请求前复位 `_headers_sent` 与 `_req_deadline`，彻底兼容反向代理长连接复用。
- **严格校验与防滥用**：`_validate_packet_schema` 与 `_handle_push_version` 严格校验非布尔型非负整数 `timestamp`/`clientTime`；预认证 POST 长度/令牌校验（413/401/403）先发送 FIN 并排空有限字节；按分桶哈希分段锁序消除 AB-BA 死锁；XFF 从右向左解析可信代理链并配合 `ZT_TRUST_X_REAL_IP`、全局每 IP 泛洪追踪、写满 507 前先执行环状裁剪、统一 JSON 错误响应并隐去版本指纹（`Server: ZeroTrust-Relay`）。
- **部署与数据保护**：默认存储目录可通过环境变量 `ZT_STORAGE_DIR` 配置（默认 `<relay-install-dir>/storage`），严格落盘权限 `0700` / `0600`，升级前先做双份 SHA-256 校验归档备份并隔离预演，确保用户分桶（`auth_<vault_id>*` / `notes_<vault_id>*`）零损兼容。

---

## 5. 构建与安装说明

1. Release APK 输出路径（未设 `ZT_KEYSTORE_PATH` 时回退 debug 签名）：
   - `authenticator/build/outputs/apk/release/authenticator-release.apk`
   - `secure-notes/build/outputs/apk/release/secure-notes-release.apk`
2. 真机建议验证清单：
   - 保留数据原地覆盖升级（`adb install -r`）与旧金库平滑迁移至 `*_v2` 硬件密钥；
   - 生物识别 / 强生物识别绑定、PIN 防爆破退避与锁定态恢复通路；
   - 物理 NTAG213/NTAG216 标签写入、回读验真与 Shamir 拼合恢复；
   - 跨设备云同步与 `.ztbak` / `.ztnote` 离线加解密导入导出。
