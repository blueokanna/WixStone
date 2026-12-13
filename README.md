# WixStone

[English](README.en.md) · [构建与部署](BuildGuide.md) · [配置模板](src/WixStone.conf) · [命令手册](WixStone.1)

WixStone 是面向锐捷和赛尔校园网的有线 IEEE 802.1X 客户端。桌面和命令行共用 Rust 认证引擎，处理 EAPOL 发现、Identity、EAP-MD5、客户端校验、心跳、重认证和注销。Linux 直接使用 `AF_PACKET`，无需 libpcap。

## 桌面客户端

Windows 下双击 `WixStone.exe` 打开登录窗口。首次使用时，如果连接页显示「启用 Npcap」，点击后按 Windows 授权提示完成官方安装向导。WixStone 会自动复查驱动并刷新网卡，按钮变为「连接网络」后即可登录。若仅驱动服务停止，点击「启动 Npcap」即可，无需重装。启动应用、输入密码或按回车都不会触发驱动安装。

如果登录前无法访问外网，可提前从 [Npcap 官网](https://npcap.com/dist/) 下载 `npcap-1.90.exe`，放在 `WixStone.exe` 旁边，再打开应用或刷新网卡。WixStone 优先使用这份本地文件，找不到时才从官网下载。两种来源都要通过 SHA-256 和 Windows 数字签名校验。校验失败时请查看日志，移除有问题的安装包后刷新重试。标准版遵循 [Npcap 使用许可](https://github.com/nmap/npcap/blob/master/LICENSE)，不附带驱动。

```powershell
cargo build --locked --release
.\target\release\WixStone.exe
```

Linux 在 X11 或 Wayland 会话中无参数启动会打开窗口，未设置 `DISPLAY` 和 `WAYLAND_DISPLAY` 时进入命令行。`--cli` 强制使用终端，`--gui` 显式打开窗口。指定配置文件等参数时默认走命令行，想在窗口中加载配置可用 `WixStone --gui -C client.conf`。macOS 用 `--gui` 打开窗口。路由器和服务器可用 `cargo build --locked --release --no-default-features` 构建纯命令行版。

- **连接**　优先使用配置中的网卡，否则优先选择链路已接通的实体以太网卡。核对网卡后输入账号、密码，按回车或点击「连接网络」。默认自动校验。修改账号会清除已加载的密码。
- **网络**　分行显示 IPv4 和 IPv6 地址。DNS 查询与认证独立，无需登录或安装抓包驱动。
- **设置**　学校明确要求时再调整组播、服务名、认证数据、IPv4 续租及 DNS。窗口使用前台模式 `-b0`，输入的凭据和设置不会写回配置。
- **日志**　显示本次会话最近 80 条记录，包括实际加载的校验方案和赛尔识别结果。断开或关闭窗口会请求注销。

## 首次连接

使用 Rust 1.95 或更新版本。以下命令从仓库根目录执行。

```sh
cargo build --release --locked
./target/release/WixStone --check -C src/WixStone.conf
./target/release/WixStone --list-interfaces
sudo ./target/release/WixStone -n enp3s0
```

将 `enp3s0` 替换为列表中的有线接口名。多网卡环境可省略 `-n`，在终端选择接口。缺少账号或密码时程序会交互读取，密码输入不回显。出现 `Authenticated` 表示认证服务器已接受本次会话。按 `Ctrl+C` 发送注销帧并退出。

| 平台 | 收发接口 | 运行条件 |
| --- | --- | --- |
| Linux、OpenWrt | `AF_PACKET` 原始套接字 | `CAP_NET_RAW` 和 `/var/run` 写权限。常规部署使用 root |
| macOS | 系统 libpcap | BPF 设备访问权限及 `/var/run` 写权限 |
| Windows | [Npcap](https://npcap.com/) | 安装与进程架构匹配的驱动，按安装策略授予抓包权限 |

Windows 下运行 `target\release\WixStone.exe --list-interfaces`，再使用 `target\release\WixStone.exe -n "以太网"`。网卡名称以本机输出为准。帮助、配置检查和网卡枚举无需 Npcap。

## 选择认证方式

| 网络要求 | 参数 | 行为 |
| --- | --- | --- |
| 标准组播发现 | `-a0` | 默认使用 `01:80:c2:00:00:03`，根据 Identity 提示识别赛尔 |
| 锐捷私有组播 | `-a1` | 使用 `01:d0:f8:00:00:03` |
| 赛尔 | `-a2` | 使用赛尔 Identity、摘要和在线响应格式，要求 `-Aauto -S0`，忽略锐捷数据文件 |
| 自动校验 | `-Aauto` | 默认值。代码段和 MD5 模板的 `0x17` 字段齐全时使用 V2，否则优先使用两份模板中的 `0x4d` 做 V3/V4 动态校验 |
| 静态兼容 | `-Alegacy` | 保留静态校验字段。未指定版本、服务或数据文件时使用内置 xrgsu 短模板 |
| 锐捷 V2 | `-Av2` | 必须有可用的 PE 或 MPF 代码段，缺失时直接报错 |
| 锐捷 V3 / V4 | `-Av3` 或 `-Av4` | 共用动态校验算法，写入 `0x4d` 属性。Start 和 Identity 使用零种子，MD5 响应使用服务器下发的 16 字节挑战 |
| 有线 1X 上网服务 | `-S1` | 在锐捷扩展模板的 `0x39` 属性中写入服务名，适用于要求该服务的办公账号 |
| 指定客户端版本 | `-v4.10` | 覆盖模板中的主、次版本号 |
| 指定认证数据 | `-f /etc/WixStone/data.mpf` | 独立载入 Start 和 MD5 模板，验证文件边界与属性长度 |

`WixStone --check` 可离线查看选中的校验方案。默认内置扩展模板使用 V3/V4。若旧 MPF 没有代码段且两份模板均无 `0x4d`，自动模式保留静态字段。执行 V3/V4 校验时，Start 和 MD5 模板必须各有一个 128 字节的 `0x4d`，缺失或损坏会在发包前报错。

标准 EAP-MD5 挑战无法单独确定锐捷版本或服务名。`-A` 对应 `Verification`，`-v` 仅设置版本号。标准组播配合自动校验时，客户端只在发现阶段根据首次 Identity 请求的 `User name` 提示识别赛尔。同一轮握手保持选定协议，重传复用已生成的响应，不会轮换算法试密码。显式指定锐捷校验方式会禁用赛尔识别。

在自动和 V2 模式下，Unix 默认查找 `/etc/WixStone/8021x.exe`。`-f` 也接受客户端可执行文件或其所在目录。提供 MPF 时优先使用同目录 `8021x.exe` 的代码段进行 V2 校验，其次使用 MPF 内嵌代码。程序只读取 PE 数据。单个 MPF 或 PE 文件上限为 32 MiB。

`-S1` 会为内置数据选择包含服务字段的扩展模板。自定义 MPF 必须在两份模板中均包含该字段。`-q SuConfig.dat` 将本地配置解码为 UTF-8 输出，内容可能包含账号信息。

## 配置与凭据

Unix 默认读取 `/etc/WixStone.conf`，Windows 默认读取 `%APPDATA%\WixStone.conf`。`-C FILE` 指定其他路径。命令行优先于 `[WixStone]` 配置段，未指定的字段采用内置默认值。配置使用 UTF-8，最大 64 KiB。段名和键名不区分大小写，重复键、未知键和越界参数会触发错误。

迁移旧配置时，先备份原文件，将程序配置段改为 `[WixStone]`，并检查 `DataFile` 路径。用 `-C` 指定迁移后的文件并执行 `--check`。程序不会自动读取或覆盖旧路径下的配置。

```sh
sudo ./target/release/WixStone -n enp3s0 -a1 -S1 -w
sudo ./target/release/WixStone --check -C /etc/WixStone.conf
sudo ./target/release/WixStone --cli
```

仅 `-w` 写回配置。该选项会保存本次使用的密码，包括从终端、`--password-stdin` 或 `--password-file FILE` 读取的密码。旧版 `Password= ` 后的空格标记可逆的 XOR/Base64 编码，文件应按明文凭据保护。Unix 写回使用同目录临时文件和原子替换，权限为 `0600`。配置须归当前有效用户或 root 所有，组和其他用户不得拥有写权限。

无人值守运行可将 `Password` 留空，通过 `--password-file` 读取受限的单行文件。账号和密码各限 64 字节。兼容参数 `-p` 会使密码出现在进程参数中。EAP-MD5 不提供服务器身份验证，适用范围限于要求该协议的可信接入网络。

## IPv4、IPv6 与 DNS

`--list-interfaces` 显示每块网卡的链路状态、IPv4 和选出的 IPv6 地址。`0.0.0.0` 和 `::` 表示尚未取得对应地址。802.1X 可以在分配 IP 之前完成。客户端每 10 秒重新读取所选接口，新地址用于后续认证。锐捷扩展模板支持链路本地地址字段 `0x36`、`0x38` 和单播地址字段 `0x4e`，优先使用全球单播地址。短模板和赛尔报文保留各自的格式。

IPv6 由系统通过 SLAAC、DHCPv6 或静态配置管理。客户端的 DHCP 续租选项只处理 IPv4。`DNS` 和 `DNS6` 留空时使用系统解析器，保留 hosts、搜索域与本机解析策略。指定服务器后，WixStone 只向指定的服务器并行查询 A 和 AAAA，UDP 应答截断时改用 TCP，查询总时限为 8 秒。两类记录可通过任一地址族的 DNS 服务器查询。IPv4 DNS 同时写入锐捷报文的四字节 DNS 字段。程序不会改写系统 DNS。

```sh
WixStone --list-interfaces
WixStone --resolve localhost
WixStone --resolve "$CAMPUS_HOST" --dns "$CAMPUS_DNS4" --dns6 "$CAMPUS_DNS6"
```

最后一条命令使用学校提供的主机名和 DNS 地址，可省略其中一个服务器。`--resolve` 对 IP 字面量直接回显。验证校园 DNS 时请使用实际域名。`Authenticated` 只表示认证成功，地址分配和解析结果应分别确认。多网卡环境下，解析和 `ping` 遵循系统路由。

## 地址管理与重连

| 配置键 | 参数 | 默认值与含义 |
| --- | --- | --- |
| `DhcpMode` | `-d` | `0` 由系统管理，`1` 首次认证后续租并再次认证，`2` 认证后续租，`3` 认证前续租 |
| `DhcpScript` | `-c` | Linux 默认 `dhclient -1`，macOS 和 Windows 使用系统 `ipconfig` |
| `IP`、`Mask` | `-i`、`-m` | 留空或由客户端执行 DHCP 时取接口值。静态掩码支持 `/0` 至 `/32`，只影响认证报文 |
| `Gateway` | `-g` | 默认 `0.0.0.0`。指定 IPv4 网关后监测 ARP 回复中的 MAC 变化 |
| `DNS`、`DNS6` | `-s`、`--dns6` | `DNS` 接受 IPv4 或 IPv6 地址。双服务器配置时分别填 IPv4、IPv6。IPv6 服务器需使用无需接口作用域的单播地址 |
| `PingHost` | `-o` | 默认关闭。可填域名、IPv4 或 IPv6。每分钟在后台解析并探测，首选地址失败时尝试另一可用地址族。探测均失败才重新认证，解析失败留到下个周期重试 |
| `Timeout` | `-t` | `8` 秒。每个握手阶段最多发送三次 |
| `EchoInterval` | `-e` | `30` 秒。`0` 关闭定时心跳，仍响应赛尔在线请求 |
| `RestartWait` | `-r` | `15` 秒。超时或被拒绝后等待重连 |
| `MaxFail` | `-l` | 连续被拒绝 `8` 次后以非零状态退出。`0` 取消上限 |
| `DaemonMode` | `-b` | `0` 前台。Unix 支持 `1` 静默、`2` 保留输出、`3` 追加到 `/var/log/WixStone.log` |
| `ShowNotify` | `-y` | 默认 `0`。Linux 桌面可设为 `1` 至 `20` 秒，依赖 `notify-send` 和可用的会话总线 |

自定义 DHCP 命令直接启动可执行文件，参数中的 `{interface}` 会替换为所选网卡名。OpenWrt 可使用 `-c 'udhcpc -n -q -i {interface}'`。由 netifd 或 NetworkManager 管理地址时，建议保留 `-d0`。网关监测只记录地址变化，系统邻居表由操作系统管理。

## 诊断

- **`--check` 成功但无法连接**　离线检查验证配置语法和认证数据。它允许凭据为空，也不打开链路。核对接口、链路状态、组播模式及运行权限。
- **认证成功后无 IPv4 地址**　检查系统 DHCP 租约和 `DhcpMode`。认证与地址分配是两个独立步骤。
- **提示缺少心跳密钥**　服务器返回的成功帧中没有可用的锐捷密钥。本次会话停用锐捷定时心跳，仍可接收重认证请求。
- **停止或重启**　`-k` 请求当前实例注销退出，`-k1` 使用本次参数重启。由 systemd 托管的实例使用 `systemctl stop WixStone` 或 `systemctl restart WixStone`。

## 项目与许可

WixStone 的 Rust 版由 **blueokanna** 编写，使用 [Cargo.toml](Cargo.toml) 构建。支持 EAP-MD5，未实现 PEAP 或 EAP-TLS。V3/V4 的校验结果已与 [MiniEAP 的固定版本](https://github.com/updateing/minieap/tree/983fd4a5851d4a344fab92666c5cdb83f26b2294) 进行离线比对。

[GPL-3.0-only](LICENSE) · [上游版权声明](NOTICE)

## 感谢人员

感谢 **HustMoon Studio** 的原作者和以下贡献者。

- HustMoon from HUST
- kkHAIKE <kkHAIKE@gmail.com> from XTU
- Microcai <microcaicai@gmail.com> from ZSTU
- Cheese Lee <cheeselee@126.com> from SYSU