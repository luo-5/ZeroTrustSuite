# 自托管 ZeroTrust 盲中继

中继只保存密文、版本索引和校验同步令牌所需的记录。**金库同步密钥仅保存在客户端**。中继准入密钥用于控制服务访问，无法解密金库。两款应用可以共用一个中继实例。用一份数据目录运行一个实例，避免两个进程同时写同一份索引。

以下步骤从仓库根目录开始。选择 Compose 或 systemd 之一，再配置同机 Nginx。示例仅用占位域名 `relay.example.com` 和回环地址。正式部署前准备自己的域名、可信证书链和证书私钥，防火墙只向客户端开放 HTTPS。

## 1. 准备私有配置

首次运行时在仓库外生成一份新的准入密钥。命令会拒绝覆盖已有文件，请保留本机的原始配置并另作离线备份。

```sh
umask 077
mkdir -p "$HOME/.config/zerotrust-relay"
export RELAY_ENV="$HOME/.config/zerotrust-relay/relay.env"
(
  set -euC
  admission="$(openssl rand -hex 32)"
  printf 'ZT_RELAY_ADMISSION_KEY=%s\n' "$admission" > "$RELAY_ENV"
)
```

仅向获准的客户端用户传递准入密钥。不要把环境文件、真实地址、证书、固定值或备份加入版本控制。不要公开 `docker compose config` 的展开结果或容器环境。可在私有环境文件中按需添加以下选项，每个变量单独一行。

| 变量 | 模板设置及用途 |
| --- | --- |
| `ZT_STORAGE_DIR` | 默认 `/var/lib/zerotrust-relay`。Compose 和 systemd 已配置，修改时须同步调整卷目标或状态目录。目录权限 `0700`，文件权限 `0600`。 |
| `ZT_RELAY_ADMISSION_KEY` | 上一步生成的随机值。两个部署模板设置 `ZT_REQUIRE_ADMISSION_KEY=1`，缺失时拒绝启动。单独运行原始 Python 脚本仍可使用既有的可选准入方式。 |
| `ZT_TRUSTED_PROXIES` | 逗号分隔的直接可信代理 IP，默认 `127.0.0.1,::1`。仅信任由自己控制的代理，按实际 TCP 对端填写单个地址。 |
| `ZT_MAX_VAULTS` | 默认最多 200 个金库。 |
| `ZT_MAX_VAULT_BYTES` | 默认每个金库 134217728 字节。请根据版本数量、图片用量和可用磁盘调整，达到配额可能返回 HTTP 507。 |

保留旧版无作用域接口禁用的默认值。容器内监听所有容器网卡，宿主机只发布 `127.0.0.1:8088`。主机上的 Nginx 经过容器网桥后，服务实际看到的 TCP 对端可能是网桥网关。先核实网桥及其访问限制，再决定是否把该网关加入 `ZT_TRUSTED_PROXIES`。未确认时保留默认值，多个用户可能共用同一限流计数。

## 2A. Compose

在装有 Docker 和 Compose v2 的主机上执行。后面用到的 `compose_relay` 函数在当前 shell 有效。

```sh
compose_relay() {
  docker compose --env-file "$RELAY_ENV" -f server/deploy/docker-compose.yml "$@"
}
compose_relay config --quiet
compose_relay up --build -d
compose_relay ps
```

镜像基于 Python 3.12 slim，仅使用标准库，以 UID/GID 10001 运行。根文件系统只读，数据保存在命名卷 `relay-data`。若改用宿主机挂载，请先为容器实际映射的 UID/GID 准备可写的专用空目录并设为 `0700`。启动时会检查准入密钥、目录模式和可写性。保留命名卷，避免删除卷的命令。更新配置后执行 `compose_relay up -d`。

## 2B. systemd

在安装了 Python 3.10 或以上版本的 Linux 主机上执行。systemd 管理动态用户及状态目录，代码目录保持只读。

```sh
sudo install -d -m 0755 /opt/zerotrust-relay
sudo install -d -m 0700 /etc/zerotrust-relay
sudo install -m 0644 server/tokyo_sync_relay.py /opt/zerotrust-relay/
sudo install -m 0600 "$RELAY_ENV" /etc/zerotrust-relay/relay.env
sudo install -m 0644 server/deploy/zerotrust-relay.service /etc/systemd/system/
sudo systemd-analyze verify /etc/systemd/system/zerotrust-relay.service
sudo systemctl daemon-reload
sudo systemctl enable --now zerotrust-relay.service
sudo systemctl status zerotrust-relay.service
```

更新代码或环境文件后重新安装对应文件并执行 `sudo systemctl restart zerotrust-relay.service`。修改单元文件时先执行 `sudo systemctl daemon-reload`。

## 3. 本地检查与 HTTPS

```sh
curl --noproxy '*' --fail --silent --show-error http://127.0.0.1:8088/api/sync/health
curl --noproxy '*' --fail --silent --show-error http://127.0.0.1:8088/api/sync/notes/health
```

两条响应都应含 `"status": "healthy"`。健康请求不会初始化金库。可加 `-H 'X-ZT-Probe: admission'` 检查是否返回 `required`。本地 HTTP 仅用于主机内的反向代理与检查。

1. 将 [Nginx 模板](deploy/nginx-relay.conf.example) 复制到 Nginx 的 `http` 配置包含目录，例如 `/etc/nginx/conf.d/zerotrust-relay.conf`。替换域名和证书文件路径，限制证书私钥权限。
2. 模板只开放 `/api/sync/`，原样保留请求路径及应用协议头。单层公网代理会用直接连接的对端地址重写两个转发地址头。保持 16 MiB 请求上限与服务器一致，避免开启请求正文或准入头日志。
3. 执行 `sudo nginx -t`，成功后执行 `sudo systemctl reload nginx`。模板要求 TLS 1.3。共用监听端口时也要核对默认虚拟主机的 TLS 策略。请在目标设备上验证 TLS 支持。
4. 各应用的同步备份中心分别填写 HTTPS 节点和准入密钥，先测试连接，确认准入通过后再同步。验证器路径为 `/api/sync`，记事本使用 `/api/sync/notes`。

## 4. 构建客户端并配置证书固定

可直接使用系统信任链。需要固定时，先通过可信渠道取得当前证书和备用公钥对应的证书。用本地证书提取 SHA-256 SPKI 的 Base64 值，分别对两张证书执行下列命令。

```sh
openssl x509 -in fullchain.pem -noout -pubkey |
  openssl pkey -pubin -outform DER |
  openssl dgst -sha256 -binary |
  openssl base64 -A
printf '\n'
```

`openssl x509` 读取文件中的第一张证书。若固定中间 CA，请单独提供相应的 CA 证书。在仓库根目录的私有 `local.properties` 中保留已有 SDK 设置，添加以下配置。主机名不带协议、端口或路径。

```properties
zt.relay.host=relay.example.com
# zt.relay.spkiPins=PRIMARY_BASE64,BACKUP_BASE64
zt.relay.pinExpiration=2030-01-01
```

要启用固定，请用已校验的两个值替换占位符并取消注释。仅使用 Base64，不带前缀。设置未来的到期日，提前为轮换发布包含备用固定值的客户端。固定仅适用于构建时配置的主机。`-Pzt.relay.*` 和相应的 `ZT_RELAY_*` 环境变量优先于本地属性。使用 JDK 17 和 Android SDK 35 执行 `./gradlew testDebugUnitTest assembleRelease --no-daemon --console=plain`。正式签名需在本地另行注入签名环境变量。

## 5. 一致性备份与恢复

先暂停客户端写入并停止服务。将整个数据目录一起备份，包含 `vault.token`、旧版令牌、索引、历史版本与最新包。单独保护私有配置和客户端恢复资料。以下命令使用只能由当前用户访问的备份文件，请把它转移到加密的离线介质。

```sh
umask 077
backup="$(mktemp "$HOME/relay-backup.XXXXXXXX")"
# Compose
compose_relay stop relay
compose_relay run --rm --no-deps -T relay tar -C /var/lib/zerotrust-relay -cf - . > "$backup" &&
  tar -tf "$backup" >/dev/null && compose_relay start relay
```

```sh
umask 077
backup="$(mktemp "$HOME/relay-backup.XXXXXXXX")"
# systemd
sudo systemctl stop zerotrust-relay.service
sudo tar -C /var/lib/zerotrust-relay -cf - . > "$backup" &&
  tar -tf "$backup" >/dev/null && sudo systemctl start zerotrust-relay.service
```

恢复时先核对归档来源与内容，保留故障卷的副本。仅向已停服的全新空卷或空状态目录解包，禁止将两个版本树直接混合。Compose 可在新卷上执行 `compose_relay run --rm --no-deps -T relay tar --no-same-owner -C /var/lib/zerotrust-relay -xf - < "$backup"`。systemd 可先创建并停止空实例，再由管理员向状态目录解包，确保所有文件归属该状态目录的服务用户，恢复目录 `0700` 和文件 `0600` 权限。

启动后复查健康状态，并用客户端检查最新版本再恢复写入。旧备份的序列号可能低于设备保存的水位。此时保留设备本地副本，核对历史版本并通过受保护的恢复流程处理，避免清除水位。定期在隔离的本地环境演练还原。
