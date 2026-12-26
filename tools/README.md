# ZeroTrustSuite 离线恢复

在自己信任的电脑上，用已知的同步密钥或单篇独立口令读取导出文件。脚本不需要 Android 设备。仅 `pull-relay` 会访问指定中继，其余命令可断网运行。请在支持隐藏输入的终端中操作。不要把口令写入命令、环境变量、脚本或日志。

## 安装

需要 Python 3.10 以上版本、`cryptography` 和 `argon2-cffi`。在仓库根目录运行以下命令。

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r tools/requirements.txt
python3 tools/zt_recovery_cli.py --help
```

Windows 可用 `py -3 -m venv .venv` 创建环境，并用 `.venv\Scripts\python.exe` 替换示例中的 `python3`。在隔离电脑上可从同一系统、架构和 Python 版本的联网电脑预先下载依赖，复制脚本、依赖清单和 wheel 目录。

```sh
python3 -m pip download --only-binary=:all: -r tools/requirements.txt -d wheels
python3 -m pip install --no-index --find-links wheels -r tools/requirements.txt
```

## 本地验证与明文恢复

```sh
python3 tools/zt_recovery_cli.py decrypt-backup backup.ztbak
python3 tools/zt_recovery_cli.py decrypt-backup backup.ztbak --namespace auth --out recovered
python3 tools/zt_recovery_cli.py decrypt-backup private.ztnote --namespace notes --out recovered
python3 tools/zt_recovery_cli.py totp backup.ztbak --watch
python3 tools/zt_recovery_cli.py export-markdown notes.ztbak --out text
python3 tools/zt_recovery_cli.py export-markdown notes.ztbak --out private-text --include-locked
```

- `decrypt-backup` 默认只显示验证摘要。`--out` 会将认证后的内容写为 `auth.json` 或 `notes.json`，可能包含全部密钥、私密记事、回收站以及图片数据。若备份中存在已到期记事，工具按电脑时钟跳过这些内容并重新编码 JSON。其余情况保留原始字节。可用 `--namespace` 防止选错应用。口令首尾空格会保留。
- `totp` 支持 SHA1、SHA256、SHA512，6 至 8 位和自定义周期。跳过回收站与 HOTP，不推进计数器。最后 5 秒显示下一组。请校准本机时钟，按 Ctrl+C 结束持续刷新。代码可能留在终端滚动记录中。
- `export-markdown` 输出编号文件，标题、标签和状态存放在 YAML 前置信息中，正文保留 Markdown 或清单。始终跳过到期记事，默认也跳过私密记事。加 `--include-locked` 后还需输入 `EXPORT` 确认。需要图片时请用完整 JSON 恢复，字段为 `attachments[].dataBase64`。
- 不覆盖已有文件。POSIX 新建目录和文件分别使用 `0700`、`0600`。请在私有加密卷中保存明文，尤其在 Windows 上先检查目录访问权限。避免云盘自动同步。Python 会清零本工具持有的可变缓冲区，解释器、加密库和终端可能保留不可变副本。

## 从自己的中继取回加密包

将下例中的占位地址替换为应用内完整的 HTTPS 中继根地址。启用准入密钥时添加 `--relay-key-prompt`。输入同步密钥和准入密钥后，客户端在本机按应用命名空间派生请求头。同步密钥不会发送给中继。

```sh
python3 tools/zt_recovery_cli.py pull-relay --url https://relay.example.com/api/sync --namespace auth --relay-key-prompt --list-versions
python3 tools/zt_recovery_cli.py pull-relay --url https://relay.example.com/api/sync --namespace auth --relay-key-prompt --out downloaded.ztbak
python3 tools/zt_recovery_cli.py pull-relay --url https://relay.example.com/api/sync --namespace notes --version v_20000101_000000_001 --out history.ztbak
```

默认拉取最新包，`--version` 指定列表中的历史版本。下载后在本机解密认证，`--out` 只保存原有加密包，随后可断网使用本地命令。仅列出版本时显示最多 100 个中继提供的 ID、时间戳和字节数。检查来源与日期，独立客户端没有手机上的防回滚水位，无法证明某个包一定是最新版本。拒绝重定向，默认使用系统 TLS 信任库，仅本机回环可使用 HTTP。

## 兼容性与验证

支持旧版 V1/V2 验证器、旧记事 SyncPacket 和 V3 认证信封，含 JSON 和文本装甲。读取上限为 16 MiB。使用 Android 对应的 Argon2id 参数限制、AES-256-GCM 帧、V3 认证头和 HMAC-SHA256 域标签。旧版外层未认证删除标记不会影响恢复结果。

```sh
python3 -m unittest discover -s tools -v
```

测试直接读取仓库中的 Android 黄金样本，在临时目录启动回环中继。运行工具本身只需脚本和依赖。
