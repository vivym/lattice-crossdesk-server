# 部署与构建指南

[返回项目首页](../README.md) · [English](DEPLOYMENT_EN.md)

[部署服务](#运行服务) · [票据验签](#ticket) · [ICE 节点](#ice) · [证书与客户端](#clients) · [状态接口](#stats) · [源码构建](#build)

## 运行服务

### 1. 准备部署配置

在已安装 **Docker Engine 和 Compose 插件**的 Linux 服务器上操作，先确认 `docker compose version` 可用。Compose 使用主机网络；`INTERNAL_IP` 必须是宿主机实际可绑定的地址。

从同一个 [GitHub Release](https://github.com/kunkundi/crossdesk-server/releases) 下载 **`compose.yaml`** 和 **`env.example`**，放在单独的部署目录中。在该目录执行：

```bash
cp env.example .env
```

Release 附件中的 `env.example` 已固定对应镜像 tag。源码仓库中的文件名是 [`.env.example`](../.env.example)，其镜像值为 `latest`；使用它时请自行选择固定发布 tag。后续 Compose 命令都在配置目录执行。

### 2. 编辑 `.env`

用文本编辑器填写以下配置，替换所有示例地址。云服务器存在公网 NAT 时，公网和内网 IP 通常不同；公网 IP 直接配置在网卡上时，两项可以相同。

| 配置 | 用途 / 默认值 |
| --- | --- |
| `CROSSDESK_IMAGE` | 使用与部署文件配套的固定发布 tag |
| `EXTERNAL_IP` | 公网 IP，用于默认 TURN 地址、防火墙与自动生成证书的默认 SAN |
| `INTERNAL_IP` | Coturn 监听和中继使用的本机网卡 IP |
| `CROSSDESK_SERVER_PORT` | WSS / HTTPS 共用端口，Compose 默认 `9099` |
| `COTURN_PORT` | STUN / TURN 端口，默认 `3478` |
| `MIN_PORT` / `MAX_PORT` | TURN 媒体端口范围，默认 `20000`–`21999`；该段位于内核临时端口段（`ip_local_port_range`，通常 `32768`–`60999`）之外 |
| `COTURN_AUTH_SECRET` | 信令服务与 Coturn 共享的签名密钥，不填入客户端 |
| `COTURN_STATELESS_NONCE_SECRET` | 独立的 nonce 密钥，生成后持久保存 |
| `CROSSDESK_DATA_DIR` | 数据与证书的宿主机目录，默认 `/var/lib/crossdesk`；Compose 将其挂载到容器内同名路径 |
| `CROSSDESK_LOG_DIR` | 业务日志的宿主机目录，默认 `/var/log/crossdesk`；Compose 将其挂载到容器内同名路径 |
| `CROSSDESK_TLS_SERVER_NAME` | 证书名，默认 `api.crossdesk.cn`；服务端与 Coturn 都按它派生证书 / 私钥文件名 |
| `CROSSDESK_TLS_CERT` / `CROSSDESK_TLS_KEY` | 容器内证书链 / 私钥的显式路径；留空则按证书名派生，设置后不再自动生成 |
| `CROSSDESK_TLS_SAN` | 自动生成证书时的 subjectAltName 列表，留空保持历史行为 `IP:<EXTERNAL_IP>` |

分别运行两次下面的命令，将两个不同的输出填入上述两个密钥字段：

```bash
openssl rand -hex 32
openssl rand -hex 32
```

可选项 `COTURN_PUBLIC_HOST` 用于向客户端公布独立的 TURN 域名 / IP，留空时使用 `EXTERNAL_IP`。`COTURN_CREDENTIAL_TTL_SECONDS` 默认 `3600` 秒，范围为 `60`–`86400`；`COTURN_LOG_LEVEL` 默认 `warning`，`COTURN_MEMORY_LIMIT` 默认 `512m`。完整参数见 [环境变量示例](../.env.example)。

Compose 部署的数据与日志目录是**宿主机路径**，容器内固定为 `/var/lib/crossdesk`、`/var/log/crossdesk`（由数据卷映射）。容器入口脚本也接受 `CROSSDESK_DATA_DIR` / `CROSSDESK_LOG_DIR` 作为**容器内路径**覆盖（默认保持旧值），供不带 Compose、自行 `docker run` 时使用；直接运行二进制时这两个变量同样生效。

`CROSSDESK_TLS_SERVER_NAME` 决定证书文件名（`<证书名>_bundle.crt`、`<证书名>.key`、`<证书名>_root.crt`），Coturn 通过 `/certs` 挂载读取同一组文件名。首次启动未提供证书时，容器按 `EXTERNAL_IP` 生成自签证书；默认只包含 `IP:<EXTERNAL_IP>` 的 SAN，使用域名访问时设置 `CROSSDESK_TLS_SAN`（例如 `DNS:signal.example.com,IP:203.0.113.10`），或直接提供 CA 签发的证书。已有证书不会被覆盖，详见下文[证书与客户端连接](#clients)。

客户端登录和会话协商时由信令服务签发临时 TURN 用户名、密码；不要在客户端或 Web 页面中配置服务器共享密钥。更新服务端时同时核对客户端的版本兼容性。

### 3. 放通端口并启动

防火墙及云安全组需要允许：

| 端口 | 协议 | 用途 |
| --- | --- | --- |
| `CROSSDESK_SERVER_PORT`，默认 `9099` | TCP | WSS、状态接口与管理后台 |
| `COTURN_PORT`，默认 `3478` | TCP / UDP | STUN / TURN |
| `MIN_PORT`–`MAX_PORT`，默认 `20000`–`21999` | UDP | TURN 中继媒体 |

保存 `.env` 后执行：

```bash
sudo docker compose config -q
sudo docker compose pull
sudo docker compose up -d --no-build
sudo docker compose ps
```

`crossdesk_server` 会首次生成证书并创建数据库；已有证书时直接复用，不会覆盖。`crossdesk_coturn` 等待证书文件就绪后启动。Compose 健康检查按服务实际加载的路径检查证书链与私钥：显式配置时使用 `CROSSDESK_TLS_CERT` / `CROSSDESK_TLS_KEY`，否则使用 `<数据目录>/certs/<证书名>_bundle.crt` 与 `<证书名>.key`。健康检查只确认文件存在，还需通过下文的状态接口及实际客户端连接验证服务。

本文连接示例均使用 Compose 默认端口 **9099**；如果修改了端口，后续 URL 和客户端配置也要一起修改。直接运行二进制且不传端口参数时，程序默认使用 **9090**。

### TURN 中继目的地址

默认配置拒绝向三个 IPv4 私网段（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`）、链路本地网段 `169.254.0.0/16` 和阿里云实例元数据地址 `100.100.100.200` 转发流量。局域网客户端仍可连接 TURN 服务并使用公网对端。

如果确需通过 TURN 访问某台内网设备，在部署目录的 `compose.yaml` 中，向 `services.coturn.command` 添加一项，例如 `--allowed-peer-ip=192.168.50.20`。请替换为实际设备地址并保留五条拒绝规则。单个地址的允许规则优先于对应网段的拒绝规则。运行 `sudo docker compose config -q` 校验配置，再运行 `sudo docker compose up -d --no-deps coturn` 应用。重建会中断该实例上已有的中继会话。

使用 `--external-ip=EXTERNAL_IP/INTERNAL_IP` 映射时，Coturn 会自动放行映射中的 `INTERNAL_IP`。如果该地址还承载 SSH、Web 等服务，可用宿主机防火墙限制 Coturn 发往此地址的流量，仅放行目的端口在 `MIN_PORT` 到 `MAX_PORT` 范围内且确由 Coturn 使用的中继连接及其回包。

<a id="ticket"></a>

### 票据验签（Lattice 变体）

本 fork 的远程控制加入默认只接受**票据（ticket-only）**：控制面签发 RS256 JWT（`aud=crossdesk-host`，默认有效期 600 秒，`jti` 防重放），客户端 join 时附上基于 `cnf` 公钥的 PoP 持有性证明，信令端只持有公钥、离线验签，因此无法通过仅复制票据来接管会话。部署时需要把控制面公钥以只读方式挂载进容器并设置下列变量；未配置公钥时票据 join 返回 `TICKET_INVALID`。

| 变量 | 默认值 | 用途 |
| --- | --- | --- |
| `CROSSDESK_TICKET_PUBKEY_FILE` | 未设置 | 控制面票据公钥（PEM）在**容器内**的路径，需要与只读挂载配合 |
| `CROSSDESK_TICKET_KID` | 空（不校验） | 期望的 JWT header `kid` |
| `CROSSDESK_TICKET_AUD` | `crossdesk-host` | 期望的票据 `aud` |
| `CROSSDESK_TICKET_ISSUER` | 空（不校验） | 期望的票据 `iss`，必须是与控制面一致的绝对 URL |
| `ALLOW_PASSWORD_JOIN` | `0` | 仅应急回滚：设为 `1` 恢复旧客户端口令 join；生产保持关闭 |

默认的官方 `compose.yaml` 不包含票据挂载；Lattice 部署变体（Lattice 主仓库的 `deploy/crossdesk/compose.yaml`）已内置公钥挂载与相应变量。自行部署时按下例修改 `compose.yaml`：

```yaml
services:
  crossdesk-server:
    volumes:
      - "./ticket:/ticket:ro"
    environment:
      CROSSDESK_TICKET_PUBKEY_FILE: "/ticket/ticket_pub.pem"
      CROSSDESK_TICKET_KID: "${CROSSDESK_TICKET_KID:-}"
      CROSSDESK_TICKET_AUD: "${CROSSDESK_TICKET_AUD:-crossdesk-host}"
      CROSSDESK_TICKET_ISSUER: "${CROSSDESK_TICKET_ISSUER:-}"
```

只分发公钥，签名私钥仅保存在控制面。轮换公钥后重启信令容器；`jti` 去重是进程内缓存，重启丢失不影响安全性（票据本身带有效期）。旧部署文件中的 `CROSSDESK_TICKET_ONLY` 当前版本不会读取：本版本默认即为 ticket-only，需要口令回退时用 `ALLOW_PASSWORD_JOIN=1`。实现与错误码见 [票据验签实现](../src/ticket_verifier.h)。

<a id="ice"></a>

### 会话 ICE 节点

默认根据 `COTURN_PUBLIC_HOST`（为空时用 `EXTERNAL_IP`）和 `COTURN_PORT` 下发 STUN、UDP / TCP TURN 节点。需要自定义完整列表时，在 `.env` 设置 `CROSSDESK_ICE_SERVERS`；它会**替代默认列表**，不是追加。示例：

```dotenv
CROSSDESK_ICE_SERVERS='[{"urls":["stun:203.0.113.10:3478"]},{"urls":["turn:203.0.113.10:3478?transport=udp","turn:203.0.113.10:3478?transport=tcp"]}]'
```

将示例 IP 换成实际地址。TURN 条目未提供 `shared_secret` 时使用 `COTURN_AUTH_SECRET`；单独指定的密钥必须与对应 TURN 服务一致，只保存在服务端。变量未设置或留空时使用默认列表；显式 `[]` 表示不下发 STUN / TURN，仅允许本地候选。

当前解析器支持 `stun:` 和 `turn:`，TURN 可选择 UDP / TCP，STUN URL 不接受 `transport` 参数；原生 ICE 路径暂不支持 `turns:`。配置最多 16 个条目、合计 32 个 URL，STUN / TURN 各最多 8 个不同节点；非法配置会阻止启动。校验规则见 [配置签发实现](../src/ice_server_config_issuer.cpp)。

上报 `ice_config_version: 1` 的客户端接收带有效期的完整会话配置，替代本地 ICE 列表；服务端同时保留旧临时 TURN 凭据以兼容相应旧客户端。备用 STUN / TURN 也应在这里配置，让原生端和 Web 使用相同节点。修改 `.env` 后重新创建信令容器；改地址不会迁移已建立的媒体路径。

<a id="clients"></a>

## 证书与客户端连接

### 信任自己的服务器证书

默认文件位于 `${CROSSDESK_DATA_DIR}/certs/`。`<证书名>` 由 `CROSSDESK_TLS_SERVER_NAME` 决定，默认 `api.crossdesk.cn`：

| 文件 | 用途 |
| --- | --- |
| `<证书名>_root.crt` | 分发到客户端的根证书（自动生成时） |
| `<证书名>_bundle.crt` | 服务端证书链（服务器证书 + 根证书） |
| `<证书名>.key` | 服务端私钥，保留在服务器 |

这些是程序约定的**文件名**，不要求服务器使用 `api.crossdesk.cn` 域名；修改 `CROSSDESK_TLS_SERVER_NAME` 会同时改变服务端与 Coturn 读取的文件名，切换名称后旧文件不再被读取。

[自动生成脚本](../docker/generate_certs.sh) 默认只把 `EXTERNAL_IP` 写为 `IP` 类型的 SAN，客户端应使用该 IP。需要按域名访问时，可用 `CROSSDESK_TLS_SAN` 指定 SAN 列表后由容器自动生成（例如 `DNS:signal.example.com,IP:203.0.113.10`）；这样生成的仍是自签根证书，需按下一节把该根证书导入客户端。生产环境更推荐使用受信任 CA 或内部 CA 签发的证书链与私钥：把证书链和私钥放到 `${CROSSDESK_DATA_DIR}/certs/<证书名>_bundle.crt` 与 `<证书名>.key`，或通过 `CROSSDESK_TLS_CERT` / `CROSSDESK_TLS_KEY` 指定容器内路径。Coturn 仍按 `<证书名>` 派生文件名读取 `/certs` 下的文件，若显式路径不在默认名称上，需要同时调整 compose 中 Coturn 的 `--cert` / `--pkey` 参数。

[启动脚本](../docker/start.sh) 只在证书链或私钥缺失时调用生成脚本，生成脚本也拒绝覆盖已有文件；升级镜像或修改 `.env` 中的 IP 后，原证书仍会生效。需要重签时先备份并移走旧文件，或手动运行生成脚本并加 `--force`（等价于 `CROSSDESK_CERTS_FORCE=1`）。使用受系统信任的 CA 证书时通常无需额外导入根证书。

手动生成一套新证书（示例使用域名 SAN、自定义证书名）：

```bash
CROSSDESK_TLS_SERVER_NAME=signal.example.com \
CROSSDESK_TLS_SAN="DNS:signal.example.com,IP:203.0.113.10" \
  bash docker/generate_certs.sh 203.0.113.10 /secure/crossdesk-certs
```

第一个参数是证书主体 IP / 主机名，第二个参数是输出目录；设置了 `CROSSDESK_DATA_DIR` 且省略第二个参数时，默认输出到 `${CROSSDESK_DATA_DIR}/certs`。脚本先写临时目录再落盘，失败不会留下半套证书。

将自己部署的 `<证书名>_root.crt` 复制到客户端后，按平台导入系统信任库（下面示例使用默认名 `api.crossdesk.cn`，自定义证书名时替换文件名前缀）：

```powershell
# Windows：管理员 PowerShell，替换为实际文件路径
certutil -addstore "Root" "C:\path\to\api.crossdesk.cn_root.crt"
```

```bash
# Ubuntu / Debian
sudo cp /path/to/api.crossdesk.cn_root.crt /usr/local/share/ca-certificates/
sudo update-ca-certificates
```

```bash
# macOS
sudo security add-trusted-cert -d -r trustRoot \
  -k /Library/Keychains/System.keychain /path/to/api.crossdesk.cn_root.crt
```

在 iPhone 或 iPad 上手动安装根证书描述文件后，打开 **设置 → 通用 → 关于本机 → 证书信任设置**，为该根证书启用完全信任。

<a id="certificate-rotation"></a>

### 更换旧版自动生成的证书

旧版脚本签发的服务器证书有效期为 3650 天，即使设备已信任根证书，iOS 仍会拒绝连接。可用 `openssl x509 -in <证书名>_bundle.crt -noout -dates` 查看服务器证书的起止日期。新版脚本签发的服务器证书有效期为 825 天，请在到期前换证。

1. 在服务器上用新版脚本运行 `bash docker/generate_certs.sh <EXTERNAL_IP> <新建空目录的绝对路径>`，将两个参数替换为实际值；使用自定义证书名或域名时，先设置 `CROSSDESK_TLS_SERVER_NAME` / `CROSSDESK_TLS_SAN`。脚本每次生成一套新证书，且拒绝覆盖目录中已有的文件。
2. 将新目录中的 `<证书名>_root.crt` 分发给所有客户端并启用信任，切换前保留对旧根证书的信任。
3. 在部署目录运行 `sudo docker compose down`。将 `${CROSSDESK_DATA_DIR}/certs` 移到备份位置，把新目录放到原来的 `certs` 路径，然后运行 `sudo docker compose up -d --no-build`。
4. 使用配置的 IP / 域名重新连接。确认客户端均可连接后移除旧根证书的信任。如需回退，停止服务、恢复备份的证书目录，再启动服务。

### 配置控制端与被控端

1. 在桌面端打开 **设置 → 常规 → 自建服务配置**。
2. 填写服务器 IP / 域名及信令端口 `9099`，确认后返回。地址不带协议、路径或端口；当前版本由服务端下发 TURN 地址，无需单独填写 TURN 端口。
3. 勾选 **自建服务配置**，点击设置窗口的 **保存**。控制端与被控端使用同一套服务。
4. 信任证书后重新连接客户端，等待连接服务器成功，使用被控端当前显示的 ID 和密码连接。

桌面端使用**系统信任库**，此弹窗没有证书文件选择器。切换服务器后重新核对设备 ID；当前桌面端自动启用 SRTP，可与浏览器互通。

- **Web：** 在主脚本加载前设置 `window.CROSSDESK_CONFIG.signalingUrl`，详见 [Web 部署指南](https://github.com/kunkundi/crossdesk-web-client/blob/HEAD/docs/DEPLOYMENT.md#configuration)。浏览器同样需要信任 WSS 证书，会话 ICE 节点由服务端下发。
- **原生移动端：** 在应用的服务器设置中填写同一信令主机与端口。证书处理受平台影响，建议使用系统受信任 CA 签发的证书，尤其是 Android；具体见 [iOS](https://github.com/kunkundi/crossdesk/tree/HEAD/apps/ios) 和 [Android](https://github.com/kunkundi/crossdesk/tree/HEAD/apps/android) 应用说明。

<a id="stats"></a>

## 服务状态接口

`GET /stats` 和 `GET /api/stats` 与 WSS 共用 HTTPS 端口，**无需管理登录**，返回汇总统计并允许跨域读取。可在服务器上使用以下命令检查；替换示例 IP，若调整了数据目录或证书名也需修改根证书路径（示例使用默认证书名 `api.crossdesk.cn`）：

```bash
curl --fail --cacert /var/lib/crossdesk/certs/api.crossdesk.cn_root.crt \
  https://203.0.113.10:9099/stats
```

使用受信任 CA 的域名证书时：

```bash
curl --fail https://your-domain.example.com:9099/stats
```

| 字段 | 含义 |
| --- | --- |
| `online_device_count` | 当前在线原生设备总数（电脑 + 移动端），排除 `web-*` 与 `C-*` |
| `online_pc_client_count` | 当前在线电脑客户端数，未上报平台的原生设备也计入此项 |
| `online_mobile_client_count` | 当前在线 iOS / Android 客户端数，按已上报平台识别，排除 `web-*` 与 `C-*` |
| `online_web_client_count` | 当前在线 `web-*` 客户端数 |
| `online_cli_client_count` | 在线 `cli-*` 控制端数量 |
| `active_connection_count` | 活动远控连接数，按 host 与各 guest 的连接分别计数 |
| `online_duration_seconds` | 当前在线设备的本次在线时长合计 |

服务端不再统计或返回累计在线、累计控制、累计被控时长。旧数据库中的对应列保留但停止读写，新数据库不创建这些列；本次在线与远控时长继续提供。

时长单位为秒。管理后台的明细接口使用 `/api/admin/*`，需要管理登录；公共状态接口不会返回设备明细。

<a id="build"></a>

## 从源码构建

CI 在 **Ubuntu 22.04、amd64 / arm64** 上构建。安装 Git、C++17 编译工具链和 [Xmake](https://xmake.io/guide/quick-start.html)；第三方 C++ 依赖由 Xmake 下载。下面的 Linux 依赖命令与 CI 基线一致：

```bash
sudo apt-get update
sudo apt-get install -y ca-certificates git curl unzip build-essential

git clone https://github.com/kunkundi/crossdesk-server.git
cd crossdesk-server
xmake f -c -m release -y
xmake b -vy crossdesk_server
```

首次构建前需确保 `xmake --version` 可用。其他系统的源码配置见 [xmake.lua](../xmake.lua)，当前发布流程只提供 Linux 二进制与容器镜像。切换 Debug 使用 `xmake f -m debug`；`xmake r -d crossdesk_server` 表示使用调试器运行。

认证队列回归与旧协议 WSS 集成测试（需要 Python 3、`websockets>=15` 和 `openssl` 命令）：

```bash
xmake b credential_queue_test credential_server_fixture
xmake r credential_queue_test
# 按当前平台、架构和构建模式替换 fixture 路径。
python3 tests/credential_server_integration.py \
  --fixture build/linux/x86_64/release/credential_server_fixture --clients 2100
```

测试在临时目录创建独立证书与数据库，验证来源等待超过 15 秒、断线释放名额、队列到期，以及集中登录、停服和重启后的再次登录。所有登录都执行真实 Argon2id 校验，模拟客户端不重试登录；TCP/TLS 握手并发限制为 64，避免本机 listen 队列先溢出。集中登录用例提高回环 IP 的来源额度，来源限额另有独立用例；结果不代表默认配置允许同一 IP 下 2100 台设备同时接纳，也不代表生产机器性能。

### 构建自己的运行镜像

Dockerfile **只打包已编译的 Linux 二进制**。先在与目标镜像架构相同的 Ubuntu 22.04 环境完成 Release 编译，再在仓库根目录执行：

```bash
# amd64；arm64 将 x86_64 替换为 arm64
install -Dm755 build/linux/x86_64/release/crossdesk_server dist/crossdesk_server
sudo docker build -f docker/dockerfile -t crossdesk-server:local .
```

在仓库根目录将 `.env.example` 复制为 `.env`，按部署章节填写配置，并将 `CROSSDESK_IMAGE` 设为 `crossdesk-server:local`。然后执行：

```bash
sudo docker compose config -q
sudo docker compose pull coturn
sudo docker compose up -d --no-build
```

直接运行二进制时，可用 `CROSSDESK_DATA_DIR` / `CROSSDESK_LOG_DIR` / `CROSSDESK_TLS_SERVER_NAME` / `CROSSDESK_TLS_CERT` / `CROSSDESK_TLS_KEY` 覆盖路径与证书身份；未设置时沿用旧默认值 `/var/lib/crossdesk`（`certs/`、`db/`）与 `/var/log/crossdesk`。二进制不会创建数据目录，也不会自动生成证书：目录由部署者预先创建，证书可用 `docker/generate_certs.sh` 生成（见上文）或改用 CA 签发的证书；容器部署由镜像入口脚本 [start.sh](../docker/start.sh) 负责建目录与按需生成证书。

### CI 测试镜像

默认分支成功构建后发布多架构 `crossdesk/crossdesk-server:test`，该 tag 随后续构建变化。测试环境可在 `.env` 中设置 `CROSSDESK_IMAGE=crossdesk/crossdesk-server:test`，再执行部署章节的拉取与启动命令。正式部署使用固定发布 tag。发布产物与镜像流程见 [CI 工作流](../.github/workflows/build.yml)。
