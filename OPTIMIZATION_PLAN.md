# ZeroTrustSuite 架构优化、安全加固与可维护性重构规划

> **设计原则**：
>
> 1. **100% 向后兼容**：升级后无缝读取手机端现有加密金库（`.enc`）、Keystore 硬件密钥与备份文件（`.ztbak`），并与现网同步服务平滑兼容。
> 2. **零明文泄露 & 零静默丢数据**：彻底消除异常吞没导致的空库覆盖、删除墓碑明文泄露与云同步盲目覆盖。
> 3. **高内聚低耦合**：下沉跨模块重复基础设施至 `:core-crypto`，将两个超长 `MainActivity.kt`（2,434 行 / 3,198 行）按 `data` / `domain` / `ui` 拆分为职责单一的小文件。
> 4. **隐私红线**：全程严禁读取 `local.properties`、`*.jks`/`*.keystore`、`apks/` 及任何个人真实凭据。

---

## 🔍 规划审查期间新发现的关键隐患（已纳入本规划）

在深入审查全量代码与测试时，除最初发现的问题外，还额外定位到 **2 个高危安全漏洞** 与 **1 个现网兼容风险**，已直接修正进下方执行步骤：

1. **[P0 新增发现，已在阶段一修复] 验证器删除墓碑明文泄露 TOTP 密钥**：
   - 原 `AccountStorage.recordDeletedAccount()` 将 `account.normalizedFingerprint()`（格式为 `issuer|name|PLAINTEXT_SECRET_KEY`）直接存入未加密 `SharedPreferences`，且 `EncryptedBackupManager` 将 `deletedTombstones` 作为**未加密 JSON 明文字段**放在 `ciphertext` 之外导出并上传云端。
   - **修正方案**：墓碑统一改为 `SHA-256("ZT_AUTH_TOMBSTONE_V2:" + ...)` 单向不可逆散列（自动迁移本地旧墓碑），并将 `deletedTombstones` 移入 AES-256-GCM 密文内部（导入时向下兼容旧格式）。
2. **[P0 新增发现，已在阶段二 UI 闭环] 记事本长按多选栏可免密直接解除私密便签锁**：
   - `secure-notes/MainActivity.kt` 的 `KeepContextualSelectionBar` 点击加锁/解锁按钮时，未验证指纹或 PIN 即可将已加锁便签改为 `isLocked = false`。
   - **修正方案**：解除任何便签的隐私锁前必须通过生物识别或 PIN 校验；首次启用隐私锁若未设置 PIN 则强制引导设置双确认 PIN。
3. **[现网兼容保护，已在阶段一落地] 东京盲中继鉴权升级需零停机过渡**：
   - 客户端新增 `X-ZT-Vault-Id` 与 `X-ZT-Auth-Token` 请求头（旧服务端会自动忽略未知 Header，不影响现网使用）；新版 `server/tokyo_sync_relay.py` 支持按 `Vault-Id` 物理分桶、首次 Token 绑定校验与滚动快照备份，并保留环境变量开关平滑过渡。

---

## 🤖 模型分工总览

| 阶段 | 指定执行模型 | 核心职责定位 | 交付里程碑 |
| :--- | :--- | :--- | :--- |
| **第一阶段 (Stage 1)** | **Gemini-4-Argon (Medium)** | 底层密码学加固、P0/P1 安全与数据丢失缺陷修复、`:core-crypto` 公共组件下沉、HOTP 完整协议支持、服务端分桶鉴权改造 | ✅ 已完成：全模块编译通过，`./gradlew.bat test` 与服务端 E2E 测试 100% 通过 |
| **第二阶段 (Stage 2)** | **Gemini-3.8-Flash (High)** | 两个巨石 `MainActivity.kt` 模块化拆分、`ViewModel` 状态收敛、多选解锁鉴权/后台自动锁交互收口、Gradle/网络安全配置、`.gitignore` 与文档/测试补齐 | ✅ 已完成：单文件控制在 80~450 行以内，`./gradlew.bat test` 与 `assembleRelease` 100% 通过 |

---

## 🛠️ 第一阶段：核心安全加固、公共层下沉与数据层重构（✅ 已完成）
>
> **执行模型**：`Gemini-4-Argon (Medium)`

### 1.1 `:core-crypto` 公共能力下沉与运行时修复

- [x] **新增 `KeystoreBlobStore.kt`**：封装统一的 `[4B ivLen][iv][ciphertext]` Android Keystore 硬件加解密读写、帧头边界校验（防损坏头触发 OOM）与 `.tmp` + `fsync` 原子替换逻辑（与现有 `.enc` 文件二进制 100% 兼容），读取损坏时自动备份为 `.corrupt.<timestamp>`（最多保留 3 份）并抛出 `VaultCorruptException`。
- [x] **新增 `SyncKeyStore.kt`**：合并 `BackupKeyManager` 与 `NotesBackupKeyManager`：
  - 保持原有 `prefsName` 与 Keystore `keyAlias` 参数化，100% 兼容已安装应用读取原密钥。
  - 自动检测旧版遗留的明文 `plain_sync_key`，迁移加密进 Keystore 后立即擦除明文项。
  - **移除源码硬编码公共默认同步密钥**：全新安装首次获取时通过 `SecureRandom` 生成 100-bit 高熵随机密钥（`ZT-XXXX-XXXX-XXXX-XXXX-XXXX`）；提供 `rotateRandomKey()` 替代原硬编码重置。
  - 提供 `deriveVaultId()` 与 `deriveAuthToken()`（基于 `HMAC-SHA256` 域分离派生，绝不泄露原始同步密钥）。
- [x] **新增 `BlindRelayClient.kt`**：合并 `CloudSyncManager` 与 `NotesCloudSyncManager`：
  - 统一封装 `/push`、`/pull`、`/health`，支持可持久化的自定义服务器 URL（强制 HTTPS，仅放行本机回环联调），自动附加 `X-ZT-Vault-Id` 与 `X-ZT-Auth-Token` 请求头。
  - 严格区分 `HTTP 404`（`PullOutcome.EmptyVault` 云端尚无记录）与网络/鉴权/5xx 异常（`PullOutcome.Failure`），供上层熔断判断。
- [x] **新增 `Base32Codec.kt` 与 `PinHasher.kt` 下沉至 `:core-crypto`**：
  - `Base32Codec` 提供统一 RFC 4648 编解码；
  - `PinHasher` 提供交互级 Argon2id（16MB / 2 轮 / 2 并行度）`v2$<saltB64>$<hashB64>` 哈希与常量时间校验。
- [x] **修复 `SecureClipboard.kt` 与 `RootAndTamperDetector.kt`**：
  - `SecureClipboard` 绑定 `applicationContext`，改用受控 `SupervisorJob` 单例作用域管理定时清理 `Job`（新复制取消旧定时器，消除协程泄漏，并兼容 Android 10+ 后台 `primaryClip == null` 时主动调用 `clearPrimaryClip()`）。
  - `RootAndTamperDetector` 补齐 `SUSPICIOUS_PACKAGES` 已安装应用包名检测。

### 1.2 `:authenticator` 数据与密码学缺陷修复

- [x] **修复删除墓碑明文泄露 (P0)**：
  - `TotpAccount` 新增 `tombstoneFingerprintHash()` / `tombstoneIdHash()`（基于 `SHA-256("ZT_AUTH_TOMBSTONE_V2:" + ...)`），`AccountStorage` 自动将本地 `SharedPreferences` 中旧版含 `|` 的明文指纹升级为单向哈希。
  - `EncryptedBackupManager` 将 `deletedTombstones` 移入内层明文 JSON 后统一进行 AES-256-GCM 加密，外层 JSON 不再暴露 `deletedTombstones` 与 `accountCount`；导入逻辑同时兼容新版 V2 内层对象与旧版 V1 数组格式。
- [x] **修复金库解密失败静默清空 (P0) & 密钥常驻内存问题**：
  - `AccountStorage` 增加 `getLastVaultError()` / `clearVaultErrorAndReset()` 与损坏文件隔离保护（`.corrupt.<ts>`），存在未恢复损坏状态时禁止空列表覆盖落盘。
  - 移除 `EncryptedBackupManager` 的 `dekCache`（消除 `String` 密码 Key 与原始 DEK 常驻堆内存及 `System.gc()`）；`TotpGenerator` 增加 `clearCache()` 供锁定时抹除解码缓存。
- [x] **补全 RFC 4226 HOTP 计数器模式支持 (P1)**：
  - `TotpAccount` 增加 `otpType: OtpType = OtpType.TOTP` 与 `counter: Long = 0L`（JSON 序列化/反序列化 100% 兼容旧数据，并增加 `period` 防除零与边界保护）。
  - `OtpUriParser` 与 `GoogleMigrationParser` 完整解析并编码 `otpauth://hotp/` 及 Protobuf `type=1 (HOTP)` / `field 7 (counter)`。
  - `AccountStorage` 新增 `incrementHotpCounter(id: String)`，`TotpGenerator` 新增 `generateForAccount()`。
- [x] **清理死代码与重复类**：删除未在 Manifest 注册的废弃 `QrScanActivity.kt`；将 `BackupKeyManager` 与 `CloudSyncManager` 切换为 `:core-crypto` 公共组件的轻量适配层。

### 1.3 `:secure-notes` 数据、PIN 鉴权与同步熔断修复

- [x] **修复 `@Immutable` 契约违规 (P1)**：`SecureNote` 所有可变属性 `var` 全部改为不可变 `val`。
- [x] **职责剥离与金库损坏保护 (P0/P1)**：
  - 新建 `NotesPreferences.kt`（管理主题、单双列视图、启动锁开关、自定义标签、删除墓碑与 Argon2id PIN 哈希）。
  - 新建 `LegacyDemoCleaner.kt`（迁出硬编码的历史演示词条识别逻辑，保持核心存储库整洁）。
  - `NotesVaultRepository` 接入 `KeystoreBlobStore` 损坏保护（`getLastVaultError()` / `clearVaultErrorAndReset()`）：若 `notes_vault.enc` 存在但解密失败，自动备份损坏文件并记录错误状态，**严禁调用 `saveNotes(emptyList())` 覆盖用户原库**。
- [x] **升级隐私 PIN 为 Argon2id 并封堵未初始化绕过漏洞 (P0)**：
  - PIN 存储升级为 `v2$<saltB64>$<argon2idHashB64>`；若检测到旧版 V1 `SHA-256` 哈希，验证通过后自动透明升级为 `v2$`。
  - 废除 `verifyPrivacyPin()` 在未设置 PIN 时“任意 >=4 位输入直接通过并激活”的逻辑；未设置时必须调用显式的 `setPrivacyPin()`。
- [x] **修复云同步盲目覆盖与确定性 Salt (P0)**：
  - `SyncManager` 移除 `dekCache` 与 `getDeterministicSalt()`，每次构建同步包均使用 `Argon2Kdf.generateSalt(16)` 真随机盐（与现有解包逻辑完全兼容），并用 `Arrays.fill` 及时抹零临时密码数组。
  - 在 `NotesCloudSyncManager` 封装安全的双向同步方法 `performSafeTwoWaySync()`：当远端返回 `EmptyVault (404)` 时才允许直接首次推送；若远端拉取报网络错误或解密失败（密钥不匹配/数据篡改），**立即返回 Failure 中止同步，绝不执行 Push 覆盖云端**。

### 1.4 `server/tokyo_sync_relay.py` 盲中继服务端加固

- [x] 支持读取 `X-ZT-Vault-Id`（严格校验 32~64 位十六进制格式防路径穿越）按独立文件分桶存储，并首次绑定校验 `X-ZT-Auth-Token`（服务端仅存 Token 的 SHA-256 摘要，常量时间比对 `hmac.compare_digest`），升级为 `ThreadingHTTPServer` 多线程并发。
- [x] 保持向后兼容：未携带 Header 的旧客户端请求以及分桶首次拉取旧数据迁移在 `ZT_ALLOW_LEGACY_UNSCOPED=1`（默认开启，可通过环境变量关闭）下无缝工作。
- [x] 增加最大请求体限制（默认 `16 MB`，防恶意超大包耗尽内存）与覆盖前保留最近 3 份历史快照（`.bak.1` ~ `.bak.3`）。

### 1.5 第一阶段验收检查

- [x] 补充/更新阶段一单元测试（`CoreSecurityPrimitivesTest`、RFC 4226 HOTP 向量测试、外层墓碑零泄露断言、随机盐连续打包断言、Python 中继 E2E 测试），运行 `./gradlew.bat test` 与 Debug/Release Kotlin 编译 100% 通过。
- [x] 更新本文件进度勾选框，向用户汇报并**提醒切换至 `Gemini-3.8-Flash (High)`**。

---

## 🧩 第二阶段：巨石 UI 模块化拆分、ViewModel 收敛与工程化完善（✅ 已完成）
>
> **执行模型**：`Gemini-3.8-Flash (High)`

### 2.1 `:authenticator` 模块化拆分（`MainActivity.kt` 2,434 行 → ~80 行）

- [x] 在 `gradle/libs.versions.toml` 与两个应用模块引入 `androidx-lifecycle-viewmodel-compose`（版本与 `lifecycleRuntimeKtx` 对齐）。
- [x] 新建 `ui/AuthenticatorViewModel.kt`：统一管理账号列表、`storage.getLastVaultError()` 损坏告警横幅、搜索过滤、防窥遮罩、生物识别锁（锁定时调用 `TotpGenerator.clearCache()`）、云端同步与导入导出状态。
- [x] 按职责拆分 UI 与工具文件（保持现有深色极简视觉风格不变）：
  - `domain/QrBitmapCodec.kt`：`renderQrCodeBitmap`、`decodeQrFromImageUri`、`vibrateFeedback`
  - `ui/AuthenticatorScreen.kt`：主界面 `Scaffold`、搜索顶栏、锁定护盾页、损坏告警卡片、空状态与列表容器
  - `ui/components/AccountCard.kt`：`GoogleStyleAccountCard`、`AccountCountdownRing`、`formatOtpCode`（使用 `TotpGenerator.generateForAccount(account, epochSeconds)`；当 `account.otpType == OtpType.HOTP` 时隐藏倒计时环，改为显示 `计数器 #${account.counter}` 与「下一组验证码」刷新按钮，点击调用 `storage.incrementHotpCounter(account.id)`）
  - `ui/components/CameraScannerOverlay.kt`：CameraX + ZXing 扫码覆层组件
  - `ui/dialogs/AddEditAccountDialogs.kt`：`GoogleStyleAddDialog`（支持切换 `TOTP` / `HOTP` 模式与初始计数器）、`EditAccountDialog`、添加方式选择弹窗与删除确认弹窗
  - `ui/dialogs/QrExportDialogs.kt`：`AccountQrCodeDialog`、`BatchMigrationQrDialog`
  - `ui/dialogs/BackupSyncDialog.kt`：`GoogleStyleBackupDialog`（将废弃的 `resetToDefault()` 替换为 `keyManager.rotateRandomKey()`「生成新随机密钥」，并新增 `CloudSyncManager.getServerUrl` / `setServerUrl` 自定义服务器地址配置项）
  - `ui/dialogs/SecurityAuditDialog.kt`：`SecurityAuditDialog`
- [x] 精简 `authenticator/MainActivity.kt` 至 ~80 行（仅保留生命周期超时回调、`otpauth://` Intent 路由与 `setContent`）。

### 2.2 `:secure-notes` 模块化拆分（`MainActivity.kt` 3,198 行 → ~110 行）与交互安全闭环

- [x] **补齐后台超时自动锁定与延迟解密**：
  - `MainActivity` 增加 `onStop` / `onStart` 60 秒后台超时自动锁定：超时后清空 `sessionUnlockedNoteIds`，若开启了启动锁则重新进入锁定界面，并安全退出正在编辑的私密便签草稿。
  - 若 `repo.getLastVaultError() != null`，展示金库损坏保护提示条（提示底层密文异常已隔离备份至 `.corrupt`，禁止静默覆盖清空）。
- [x] **修复多选栏免密解锁与首次 PIN 引导**：
  - 多选栏（`KeepContextualSelectionBar`）批量解除已加锁便签、以及编辑器内关闭已加锁便签的隐私锁时，若当前便签尚未在会话中解锁，必须先通过 `onRequestBatchUnlockAuth` / `onRequestPrivacyAuth` 校验身份。
  - 当尚未设置自定义 PIN（`!repo.hasCustomPrivacyPin()`）且用户触发 PIN 设置时，弹出**「设置新安全 PIN（两次输入确认）」**对话框调用 `repo.setPrivacyPin()`。
- [x] **修复同步密钥输入卡顿并支持自定义服务器地址**：
  - `CloudSyncDialog` 移除 `onValueChange` 逐字写 Keystore 的逻辑，改为显式「保存密钥」与「生成随机密钥」（调用 `keyManager.rotateRandomKey()`，消除 `resetToDefault()` 弃用警告），增加 `NotesCloudSyncManager.getServerUrl` / `setServerUrl` 自定义服务器地址设置项，同步按钮统一调用 `NotesCloudSyncManager.performSafeTwoWaySync()`。
- [x] 新建 `ui/NotesViewModel.kt` 并按职责拆分 UI 文件（严格保持 `168.dp` / `118.dp` 等高方框网格与 4 套主题视觉不变）：
  - `ui/screens/KeepMainBoardScreen.kt`：主页网格、分区状态条、损坏保护横幅与批量操作协调
  - `ui/screens/KeepNoteEditorScreen.kt`：便签/清单编辑器与底部工具抽屉（含 `KeepChecklistEditorRow`、`KeepColorPaletteSelector`）
  - `ui/screens/KeepStartupLockScreen.kt`：全局启动锁界面
  - `ui/components/KeepBars.kt`：`KeepFloatingSearchBar`、`KeepContextualSelectionBar`、`KeepBottomQuickBar`
  - `ui/components/KeepNoteCard.kt`：等高方框便签卡片
  - `ui/components/KeepNavigationDrawer.kt`：侧边抽屉导航与 `KeepEmptyStateView`
  - `ui/dialogs/PrivacyPinDialogs.kt`：`PrivacyPinSetupDialog`（首次设置双确认）+ `PrivacyPinVerificationDialog`（验证）
  - `ui/dialogs/SecurityAndThemeDialog.kt`：外观与安全设置弹窗
  - `ui/dialogs/CloudSyncDialog.kt`：云端同步与离线备份管理弹窗
- [x] 精简 `secure-notes/MainActivity.kt` 至 ~110 行。

### 2.3 构建配置、网络安全、Git 规范与全量测试验收

- [x] 新增 `res/xml/network_security_config.xml` 并在两个 `AndroidManifest.xml` 中启用（默认 `cleartextTrafficPermitted="false"`，仅放行 `127.0.0.1` / `localhost` 便于本地联调），同时移除不再需要的 `android:largeHeap="true"`。
- [x] 优化两个应用模块的 `build.gradle.kts`：支持从环境变量（`ZT_KEYSTORE_PATH` 等）加载正式签名配置（**严禁读取 `local.properties` 或任何密钥文件**），未提供环境变量时平滑回退 `debug` 签名以保证开箱即编译。
- [x] 在根目录创建 `.gitignore`（严格忽略 `local.properties`、`*.jks`、`*.keystore`、`apks/`、`**/build/`、`.gradle/`、`.kotlin/`）。
- [x] 更新 `README.md` 与 `BUILD_REPORT.md`（同步最新分层目录结构、安全机制说明与实际产物大小）。
- [x] 补充单元测试并执行 `./gradlew.bat test` 与 `./gradlew.bat assembleRelease`，确认 0 编译错误、100% 测试通过，勾选本规划全部复选框。
