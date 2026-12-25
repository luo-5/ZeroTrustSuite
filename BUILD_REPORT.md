# ZeroTrust Security Suite — 架构重构、安全加固与全量验收报告 (v2.3 正式版)

**最后构建时间**: 2026-10-31  
**构建状态**: `BUILD SUCCESSFUL` (216 项构建任务顺利完成，全量单元测试 100% 通过，R8 Release 打包顺利完成)  
**架构模式**: 模块化分层 (`data` / `domain` / `ui` / `viewmodel`) + 底层密码学公共引擎下沉 (`:core-crypto`)

---

## 📦 最新构建产物 (Release APK)

| 应用名称 | 文件路径 | 文件大小 | 构建配置 |
| :--- | :--- | :--- | :--- |
| **ZeroTrust 2FA 身份验证器** | `authenticator/build/outputs/apk/release/authenticator-release.apk` | **5.56 MB** (5,837,916 Bytes) | R8 Minify + Resource Shrinking + Release Signing 回退机制 |
| **ZeroTrust Keep 安全记事本** | `secure-notes/build/outputs/apk/release/secure-notes-release.apk` | **4.85 MB** (5,087,385 Bytes) | R8 Minify + Resource Shrinking + Release Signing 回退机制 |

---

## 🛡️ 本次架构重构与安全加固核心交付成果

### 1. 底层密码学能力标准化沉淀 (`:core-crypto`)
- **`KeystoreBlobStore`**: 硬件级 KeyStore 封装，支持原子写入（`.tmp` + `fsync`）、破坏性帧头越界保护，损坏自动隔离为 `.corrupt.<timestamp>`。
- **`SyncKeyStore`**: 统一同步密钥派生中心，支持真随机 `SecureRandom` 100-bit 高熵密钥，派生域隔离的 `VaultId` 与 `AuthToken`。
- **`BlindRelayClient`**: 统一安全盲中继 HTTP 客户端，支持持久化自定义服务器 URL、TLS 强制校验与状态分级（空库 vs 故障熔断）。
- **`PinHasher` & `Base32Codec`**: Argon2id 密码散列引擎与标准 RFC 4648 Base32 编解码器下沉。
- **`SecureClipboard`**: 基于受控协程单例作用域的自毁剪贴板，彻底杜绝协程泄漏与悬挂定时器。

### 2. 身份验证器 (`:authenticator`) 安全与模块化
- **消除墓碑明文泄露 (P0)**: 彻底废除明文指纹，升级为不可逆单向 SHA-256 哈希；外层未加密备份 JSON 移除所有敏感墓碑明文。
- **HOTP 计数器模式完整支持 (RFC 4226)**: 支持导入、解析与手动步进 HOTP 验证码，在卡片上动态切换倒计时环与计数器步进按钮。
- **巨石代码全面拆分**: `MainActivity.kt` 由 2,434 行大幅精简至 ~80 行，状态完全收敛至 `AuthenticatorViewModel`。
- **组件化分解**:
  - `domain/QrBitmapCodec.kt`: 纯离线二维码生成、相册解析与振动反馈
  - `ui/components/AccountCard.kt`: 谷歌风格验证码卡片与倒计时环
  - `ui/components/CameraScannerOverlay.kt`: CameraX 扫码覆层
  - `ui/dialogs/`: 账号增删改、备份同步、迁移二维码、安全审计弹窗

### 3. 安全记事本 (`:secure-notes`) 安全闭环与架构解耦
- **修复批量多选免密解锁漏洞 (P0)**: 无论是单条便签还是长按多选批量解密，均强制前置指纹/PIN 身份鉴权。
- **双确认 PIN 引导机制**: 首次开启安全锁若无 PIN，强制通过二次输入确认设置 PIN，防止误操作或空密码绕过。
- **后台 60 秒自动锁定**: 切入后台超过 60 秒自动清除会话授权、重新激活启动锁，并自动安全收起处于编辑态的私密记事。
- **金库损坏保护横幅**: 底层密文出现硬件故障或损坏时，自动隔离保护原始文件并展示醒目警告，禁止静默覆盖清空用户数据。
- **巨石代码全面拆分**: `MainActivity.kt` 由 3,198 行精简至 ~110 行，状态完全收敛至 `NotesViewModel`。
- **组件化分解**:
  - `ui/screens/KeepMainBoardScreen.kt`: 主界面网格与分区流转
  - `ui/screens/KeepNoteEditorScreen.kt`: 记事与清单编辑器
  - `ui/screens/KeepStartupLockScreen.kt`: 全局启动锁
  - `ui/components/KeepBars.kt`: 搜索栏、多选栏、底部工具栏、调色板
  - `ui/components/KeepNoteCard.kt`: 168dp / 118dp 统一等高方框卡片
  - `ui/components/KeepNavigationDrawer.kt`: 侧边抽屉与空状态
  - `ui/dialogs/`: PIN 设置验证、安全与主题、云端同步弹窗

### 4. 服务端盲中继加固 (`server/tokyo_sync_relay.py`)
- **多租户分桶隔离**: 基于 `X-ZT-Vault-Id` 物理独立落盘，杜绝全局单一文件冲突。
- **首次绑定 Token 鉴权**: 基于 `X-ZT-Auth-Token` 认证，服务端仅存储 SHA-256 摘要并进行常量时间校验。
- **滚动备份与安全限制**: 写入前自动轮转保留 `.bak.1` ~ `.bak.3` 三代历史快照，请求体限制最大 16MB。

### 5. 工程配置与合规
- **网络安全策略**: 两个模块均配置 `res/xml/network_security_config.xml`，全域禁止明文 HTTP（仅放行回环测试）。
- **内存优化**: 移除了无序的 `android:largeHeap="true"`，杜绝内存滥用掩盖泄漏。
- **签名配置解耦**: 采用环境变量（`ZT_KEYSTORE_PATH` 等）驱动 Release 签名，平滑回退，严禁硬编码或读取密码文件。
- **版本控制安全**: 根目录建立完备的 `.gitignore`，将所有密钥、凭证、构建产物与临时文件严格排除在 Git 之外。

---

## 🧪 验证结果汇总

- **测试套件**: `./gradlew.bat test` 100% 通过（覆盖核心密码学原语、HOTP、金库隔离与损坏保护）。
- **正式构建**: `./gradlew.bat assembleRelease` 100% 通过，产物签名与 R8 混淆校验无误。
