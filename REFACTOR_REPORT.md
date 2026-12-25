# ZeroTrustSuite v3.0 全量重构与安全硬化验收报告

> 交付分支：`refactor/v3` | 基线快照：`a03380e` | 验收日期：2026-12-03

---

## 1. 重构总览与核心指标

本次重构将原有三模块单体结构拆解并重塑为五模块高内聚架构（`:core-crypto`、`:core-sync`、`:core-ui`、`:authenticator`、`:secure-notes`），并同步完成东京盲存储中继 `server/tokyo_sync_relay.py` v4.1 线上热升级。

| 指标项 | 实测结果 | 门禁要求 |
| --- | --- | --- |
| Android 模块总数 | 5 个（`:core-crypto` / `:core-sync` / `:core-ui` / `:authenticator` / `:secure-notes`） | 5 模块高内聚 |
| Kotlin 源码文件总数 | **182** 个（合计 **39,255** 行） | — |
| 单 `.kt` 文件最大行数 | **414** 行（`NotesVaultDiskStore.kt`），**0** 个文件超限 | 全部 `<= 420` 行 |
| UI 模块 Emoji 残留 | `:core-ui` / `:authenticator` / `:secure-notes` 均为 **0** | 零 Emoji（纯矢量图标） |
| Android JVM 单元测试 | **147** 项测试（34 个测试套件）：**0** 失败、**0** 错误、**0** 跳过 | 100% 通过 |
| Python 中继单元测试 | **17** 项测试（`Ran 17 tests in 13.727s OK`） | 100% 通过 |
| Release R8 APK 产物 | `authenticator-release.apk`：**4,326,905** 字节<br>`secure-notes-release.apk`：**3,945,018** 字节 | Release 打包通过 |

### 各模块源码与测试明细

| 模块 | `.kt` 文件数 | 总行数 | 最大文件（行数） | 测试套件 | 通过 / 失败 / 错误 / 跳过 |
| --- | ---: | ---: | --- | ---: | --- |
| `:core-crypto` | 35 | 6,278 | `Wave6CryptoRedTeamFixTest.kt` (376) | 8 | 34 / 0 / 0 / 0 |
| `:core-sync` | 14 | 3,496 | `RelayApiClient.kt` (378) | 4 | 19 / 0 / 0 / 0 |
| `:core-ui` | 35 | 8,086 | `SecurityCenterScreen.kt` (398) | 2 | 7 / 0 / 0 / 0 |
| `:authenticator` | 49 | 10,220 | `CompactVaultNfcSection.kt` (401) | 12 | 49 / 0 / 0 / 0 |
| `:secure-notes` | 49 | 11,175 | `NotesVaultDiskStore.kt` (414) | 8 | 38 / 0 / 0 / 0 |
| **Android 合计** | **182** | **39,255** | **414** | **34** | **147 / 0 / 0 / 0** |

---

## 2. 分波次演进里程碑

| 波次 | Git 提交 | 主要完成内容 |
| --- | --- | --- |
| Wave 0 | `88cdd00` | 建立 V1/V2 全格式黄金兼容测试向量与 LF 行尾规范 |
| Wave 1 | `45ec9dd` | 构建 `:core-crypto` Keystore V2 (`*_v2`)、`SecureBytes`、`PinAttemptLimiter`、NFC 加固与强生物识别密钥引擎 |
| Wave 2 | `3e49908` | 构建 `:core-sync` `ZeroTrustEnvelopeV3`、防回滚状态存储、SPKI 证书固定与东京中继 v4 备份测试上线 |
| Wave 3 | `0f9207c` | 构建 `:core-ui` 统一 M3 主题与共享锁定屏、安全中心、同步中心、版本选择器与 NFC 界面 |
| Wave 4 | `4d14342` | 完成 `:authenticator` 方案 A 极简重构、状态机收敛与同步管线接入 |
| Wave 5 | `eca08e5` | 完成 `:secure-notes` 拆解、隐私侧信道收口并移除旧版中继客户端 |
| Wave 6 | 本次最终提交 | 完成跨端独立红队安全审计 P0/P1/P2 全量闭环、东京中继 v4.1 Keep-Alive 与请求隔离修复、全量 Clean 构建验证 |

---

## 3. 安全深度硬化与 Wave 6 红队审计闭环

### 3.1 核心密码学与本地存储（`:core-crypto` & `:core-sync`）
- **Keystore V2 与 Fail-Closed 保护**：`SyncKeyStore` 在硬件密钥或解密异常时抛出 `SyncKeyUnavailableException` 拒绝静默降级；`KeystoreBlobStore` 使用 `createTempFile` 原子替换并写入 `.migrated_to_v2` 标记防止并发重复迁移。
- **PIN 退避与强生物识别绑定**：`PinAttemptLimiter` 改为原子提交防多实例/并发旁路；`AuthBoundKeyManager` 与 `BiometricCryptoHelper` 严格校验 Strong Biometric，强制开启启动锁并提供 `clearVaultErrorAndReset()` 同步清除强生物识别绑定避免死锁。
- **内存与传输边界**：`AeadCipher` 拒绝全零 AES-256 密钥；引入 `WipeableByteArrayOutputStream` 与 `WindowHardener`；`RollbackStateStore` 禁止历史水位回退并校验 `prevCipherHash` 链；`LegacyEnvelopeDecoder` 隔离外层不可信墓碑字段；`RelayApiClient` 收敛异常日志与错误脱敏。

### 3.2 应用端状态机与 UI 侧信道（`:core-ui` / `:authenticator` / `:secure-notes`）
- **彻底封堵锁屏绕过漏洞**：移除 `:authenticator`（`AuthenticatorScreen.kt`）与 `:secure-notes`（`NotesRootScreen.kt`）在锁定态打开恢复中心时直接触发 `onUnlocked()` 的后门；改为由 `ZeroTrustLockScreen` + `ZeroTrustLockedRecoverySheet` 经由 `AuthLockedRecoveryExecutor` / `NotesLockedRecoveryExecutor` 实校验 PIN 退避限流、`.ztbak` 解密或云端同步密钥恢复后方可原子解锁并重写金库。
- **敏感视图防截屏与状态清空**：`ZeroTrustLockScreen`、二维码导出（含 `Bitmap.recycle()`）、NFC 读写页、冲突解决密钥查看（需经 `REVEAL_CONFLICT_SECRETS` 二次生物识别/PIN 认证）以及备份导出（`EXPORT_ENCRYPTED_BACKUP`）统一接入 `HardenSensitiveWindow()`；锁定态（`.locked()`）同步清空内存明文、`pending*` 暂存状态与错误提示。
- **侧信道与密文异常区分修复**：`NotePrivacyPolicy` 排除回收站中已锁笔记标签泄露；`NotesBackupImportProcessor` 对单篇加密导入提示脱敏并校验命名空间；`NotesVaultDiskStore` 优先拦截 `SecurityException` 防止锁屏状态下误将金库文件重命名为 `.corrupt.*`，同时确保软件层 `AeadCipher.decrypt` 损坏异常不会被误判为 Keystore 锁定异常；双应用 `AndroidManifest.xml` 均配置 `android:fullBackupContent="false"`。

---

## 4. 盲存储中继服务端 v4.1 升级与零损备份验证

- **双份备份与校验**：
  - 服务端归档：`/opt/zerotrust_relay_backups/pre_v4_<timestamp>.tar.gz`（权限 `0600`）
  - 本地归档：`.relay_backups/pre_v4_<timestamp>.tar.gz`（已纳入 `.gitignore`，未入库，与远端 SHA-256 校验一致）
- **v4.1 服务端核心修复**：
  - `handle_one_request()` 每次请求前复位 `_headers_sent` 与 `_req_deadline`，彻底修复反向代理复用 HTTP/1.1 Keep-Alive 长连接导致的超时错误；
  - `_validate_packet_schema` 与 `_handle_push_version` 严格校验非布尔型非负整数 `timestamp`/`clientTime`；
  - 预认证 POST 长度/令牌校验（413/401/403）先发送 FIN 并排空有限字节；按分桶哈希分段锁序消除 AB-BA 死锁；XFF 从右向左解析可信代理链并配合 `ZT_TRUST_X_REAL_IP`、全局每 IP 泛洪追踪、写满 507 前先执行环状裁剪、统一 JSON 错误响应并隐去版本指纹（`Server: ZeroTrust-Relay`）。
- **线上状态复核**：
  - `zerotrust-relay.service` 状态：`active`；
  - `https://<your-relay-domain>/api/sync/health` 与 `/api/sync/notes/health` 均返回 `{"status":"healthy","service":"ZeroTrust Blind Storage Relay","version":4,...,"max_versions_per_vault":300}`；
  - 存量用户分桶目录（`auth_<vault_id>*` 与 `notes_<vault_id>*`）全程只读核验完好无损。

---

## 5. 真机验证清单

1. Release APK 构建输出路径（未设 `ZT_KEYSTORE_PATH` 时回退 debug 签名）：
   - `authenticator/build/outputs/apk/release/authenticator-release.apk`
   - `secure-notes/build/outputs/apk/release/secure-notes-release.apk`
2. 建议连接物理测试机后依次验证：
   - 冷启动从旧版金库迁移至 `*_v2` 密钥与首次打开防窥/生物识别验证；
   - 锁定态从 `.ztbak` 备份或盲中继云端恢复通路；
   - 物理 NTAG213/NTAG216 标签读写与跨应用联调同步。
