# ZeroTrustSuite v3.0.1

ZeroTrustSuite 是一套基于零知识端到端加密（E2EE）架构的双应用 Android 安全套件与可验证盲存储同步中继，由本地加密验证器（`:authenticator`）与端到端加密安全记事本（`:secure-notes`）组成。

## 模块架构（五模块高内聚）

| 模块 / 服务 | 职责定位 | 规模与测试 |
| --- | --- | --- |
| `:core-crypto` | 硬件 Keystore V2 (`*_v2` 别名 + 领域隔离 AAD)、`SecureBytes` / `WipeableByteArrayOutputStream` 内存擦除、`AeadCipher` (AES-256-GCM)、Argon2id、PIN 持久化退避、`AuthBoundKeyManager` 强生物识别硬件密钥、NFC 标签读写与 NTAG21x 可逆写保护、`WindowHardener` 防截屏工具 | 36 `.kt`，36 项单测 |
| `:core-sync` | `ZeroTrustEnvelopeV3` 统一认证信封、`RollbackStateStore` 防回滚序列与前驱密文哈希链、`LegacyEnvelopeDecoder` 外层不可信元数据隔离、`RelayApiClient` 可配置 SPKI 固定客户端与 V1/V2 版本化云同步协议 | 14 `.kt`，19 项单测 |
| `:core-ui` | 统一 Material 3 主题系统（`ZeroTrustTheme`）、`ZeroTrustLockScreen` 与加密恢复弹窗、`BiometricReAuthGate`、通用 `SecurityCenterScreen` / `SyncBackupCenterScreen` / `CloudVersionPickerScreen` 及 NFC 共享交互组件 | 35 `.kt`，8 项单测 |
| `:authenticator` | 方案 A 极简单页 TOTP/HOTP 令牌库：搜索、防窥遮罩、三项极简添加面板（扫码/相册/手动）、单点复制、长按操作、Google Authenticator 迁移导入导出、`.ztbak` 与 NFC 防篡改离线备份 | 50 `.kt`，49 项单测 |
| `:secure-notes` | Keep 风格端到端加密记事本：单篇加密分享、标签权限与隐私侧信道隔离、生物识别/PIN 双锁、`.ztbak` / `.ztnote` 导出导入、操作前加密快照恢复与盲中继多版本同步 | 50 `.kt`，38 项单测 |
| `server/tokyo_sync_relay.py` | 零知识盲存储中继服务端 v4.1：按 Vault-Id 物理分桶、V2 版本化环状裁剪与预认证限流隔离、HTTP/1.1 Keep-Alive 请求边界复位与服务端防滥用硬化 | Python 单文件 + 17 项集成单测 |

## 安全特性概览

- **端到端加密与防回滚**：同步负载封装于 `ZeroTrustEnvelopeV3`，外层元数据与密文哈希绑定进入 AES-256-GCM AAD，配合 `RollbackStateStore` 检测回滚降级。
- **Android Keystore V2 硬化**：升级 `*_v2` 硬件密钥别名、开启 `setUnlockedDeviceRequired(true)`（API 28+）、独立用途域 AAD、原子写盘及 `.migrated_to_v2` 迁移防呆；正式版清单设置 `android:fullBackupContent="false"`。
- **可选强生物识别硬件密钥绑定**：通过 `AuthBoundKeyManager`（`CryptoObject`）绑定强生物识别会话密钥，强制开启启动锁，并提供同步密钥与加密备份恢复通路。
- **传输层与防窥防护**：支持通过 `local.properties` 或环境变量为默认中继域名注入 CA SPKI 证书固定（构建期动态生成 `network_security_config.xml`，正式版严禁明文 HTTP，切换自定义中继 URL 时自动回退系统信任库）；敏感页面、二维码导出、NFC 与冲突解密视图统一调用 `HardenSensitiveWindow()` 启用 `FLAG_SECURE`。

## 验证器的离线迁移

在同步备份中心点击“导入备份”，选择 `.ztbak`、Aegis JSON、`.2fas` 或 Ente 导出的标准 URI 文本。支持 Aegis 密码槽和 2FAS 口令加密文件，口令保留首尾空格。纯文本中每行放一条 TOTP 或 HOTP URI，空行及以 `#` 开头的行会被忽略。文件上限为 16 MiB，第三方迁移每批最多 10,000 条。

变更前会保存一份可撤销的加密快照。重复账号保留本机配置，HOTP 仅前进到更高的计数值。导入报告显示新增、计数器更新、重复和无效条数。请优先选择 V3 加密备份。标准 URI 文本包含明文密钥，二次验证后只能导出至手动选择的位置，迁移完成后请删除该文件。

## 验证器日常使用

TOTP 周期最后 5 秒会显示下一组动态码，开启防窥后两组同时遮罩。编辑账号时用逗号分隔标签，可在首页按标签筛选或搜索。移入回收站后可立即撤销，或在回收站中恢复。回收站随加密金库一起备份和同步，不参与明文 URI 导出。满 30 天后，在下次加载或保存金库时清理并记录删除标记。永久删除不会改写已导出的备份。

## 加密图片与云端差异

记事编辑器可选取最多 4 张图片，每张原图最多 16 MiB。在内存中将长边缩至 1600 像素以内，转成不含原始 EXIF 的 JPEG，每张不超过 512 KiB。图片随金库、云包和加密单篇备份保存。文本分享和 Markdown 导出不带图片。编码后的金库预算为 12 MiB，包含 JSON、删除标记和为同步封装预留的 256 KiB。超限时需减少内容再保存。

在云端历史中单选一个版本，点“对比差异”。它会显示从本机到所选版本的新增、移除和修改，任一侧仍锁定的私密记事只显示占位提示。对比不会改变同步水位。确认后验证身份、复核快照并按原有规则合并，保留冲突副本。可从同步中心撤销最近一次合并。

## 纸质应急恢复单

两款应用都可以在同步备份中心选择“导出纸质应急恢复单 (PDF)”。确认风险并验证身份后，在系统文件选择器中选择离线存储位置。每份单页 A4 包含当前应用的密钥和二维码、金库指纹、节点地址、恢复步骤和 NFC 分片位置记录栏。默认不打印准入密钥。打印后请锁入保险箱，清理多余文件与打印队列。换密钥后请更新纸质记录。

## 电脑离线恢复

[Python 恢复工具](tools/README.md)支持 V1/V2/V3 备份、单篇记事、动态码查看、Markdown 导出和中继版本拉取。默认仅验证备份，密钥在终端中隐藏输入。明文导出请使用受保护的本地目录。

## 前台自动同步

两款应用默认仅手动同步。在同步备份中心验证身份后可选择“Wi-Fi 或不限流量”或“任何网络”。仅在前台已解锁、当前页面允许合并且网络符合策略时，最后一次保存约 15 秒后再拉取、合并并按需上传。锁定、切到后台或关闭自动同步会取消等待和正在执行的自动请求。切换节点或更换密钥会重新标记待同步，请先确认目标节点。

顶栏转圈表示同步中，琥珀点表示待上传，红点提示上次失败或存在需要确认的变更。失败后暂停重试，可手动同步或在下次编辑后重试。无点表示没有已知的待上传更改。待上传和失败状态可跨重启保留，应用不会为后台任务保存解锁密钥。首次同步也会检查旧版单包，已同步过的节点如果丢失版本列表将暂停写入。

## 中继节点与连接测试

在同步备份中心展开高级设置，可保存最多 5 个命名节点。选中备用节点后点击“切换到此节点”并验证身份才能切换。软件自动沿用旧版地址与准入密钥，第一次保存配置时将旧密钥转为绑定应用、节点 ID 与地址的 Keystore V2 密文。更换地址需重填准入密钥。切换节点保留本地金库，各节点分别记录同步水位。切回原节点会继续检查先前接受的版本链。

“测试连接”只读取中继的 `/health`，使用 `X-ZT-Probe: admission` 请求准入状态。可选的 `X-ZT-Relay-Key` 只用于该请求。探测不携带金库 ID、同步令牌或数据，服务端不创建金库、目录或令牌。未携带探测头的健康请求保持 v4.1 行为。旧版响应缺少 `admission` 字段时，界面会明确显示准入未验证。TLS 由系统信任链验证，界面只对构建时配置的默认主机标注有效期内的 SPKI 固定配置。

## 本地配置注入（中继域名与 SPKI 证书固定）

仓库默认使用占位域名 `relay.example.com` 且不包含私人基础设施信息。请参考根目录 [`local.properties.example`](local.properties.example) 在本地 `local.properties`（已被 `.gitignore` 忽略）中配置自己的中继节点：

```properties
zt.relay.host=relay.your-domain.example
zt.relay.pinExpiration=2030-01-01
zt.relay.spkiPins=<PRIMARY_CA_SPKI_SHA256_BASE64>,<BACKUP_ROOT_SPKI_SHA256_BASE64>
```

也支持通过环境变量 `ZT_RELAY_HOST`、`ZT_RELAY_SPKI_PINS`、`ZT_RELAY_PIN_EXPIRATION` 或 Gradle `-P` 参数覆盖。

## 构建与测试

```powershell
# 运行全部 5 个 Android 模块单元测试 + R8 Release 打包
.\gradlew.bat clean testDebugUnitTest assembleRelease --console=plain

# 运行盲存储中继服务端测试（17 项）
python -m unittest discover -s server -v
```

> 说明：正式版签名通过环境变量 `ZT_KEYSTORE_PATH`、`ZT_KEYSTORE_PASSWORD`、`ZT_KEY_ALIAS`、`ZT_KEY_PASSWORD` 注入；未设置时 Release 任务会回退至调试签名配置并打印 `[SECURITY WARNING]`。连接真机后可执行以下命令原地覆盖安装：

```powershell
adb install -r authenticator/build/outputs/apk/release/authenticator-release.apk
adb install -r secure-notes/build/outputs/apk/release/secure-notes-release.apk
```
