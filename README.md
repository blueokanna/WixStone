# Mentorust

[English](README.en.md) · [构建与部署](BuildGuide.md) · [配置模板](src/mentorust.conf) · [命令手册](mentorust.1)

Mentorust 是面向锐捷和赛尔校园网的有线 IEEE 802.1X 客户端。Rust 版实现了 EAPOL 发现、Identity、EAP-MD5、锐捷 V2 客户端校验、在线心跳、重认证和注销。Linux 直接使用 `AF_PACKET`，构建和运行均无需 libpcap。

## 首次连接

使用 Rust 1.95 或更新版本。以下命令从仓库根目录执行。

```sh
cargo build --release --locked
./target/release/mentorust --check -C src/mentorust.conf
./target/release/mentorust --list-interfaces
sudo ./target/release/mentorust -n enp3s0
```

将 `enp3s0` 替换为列表中的有线接口名。多网卡环境可省略 `-n`，在终端选择接口。缺少账号或密码时程序会交互读取，密码输入不回显。出现 `Authenticated` 表示认证服务器已接受本次会话。按 `Ctrl+C` 发送注销帧并退出。

| 平台 | 收发接口 | 运行条件 |
| --- | --- | --- |
| Linux、OpenWrt | `AF_PACKET` 原始套接字 | `CAP_NET_RAW` 和 `/var/run` 写权限。常规部署使用 root |
| macOS | 系统 libpcap | BPF 设备访问权限及 `/var/run` 写权限 |
| Windows | [Npcap](https://npcap.com/) | 安装与进程架构匹配的驱动，按安装策略授予抓包权限 |

Windows 下运行 `target\release\mentorust.exe --list-interfaces`，再使用 `target\release\mentorust.exe -n "以太网"`。网卡名称以本机输出为准。帮助、配置检查和网卡枚举无需 Npcap。

## 选择认证方式

| 网络要求 | 参数 | 行为 |
| --- | --- | --- |
| 标准组播发现 | `-a0` | 默认使用 `01:80:c2:00:00:03`，根据 Identity 提示识别赛尔 |
| 锐捷私有组播 | `-a1` | 使用 `01:d0:f8:00:00:03` |
| 赛尔 | `-a2` | 使用赛尔 Identity、摘要和在线响应格式 |
| 有线 1X 上网服务 | `-S1` | 在锐捷扩展模板的 `0x39` 属性中写入服务名，适用于要求该服务的办公账号 |
| 指定客户端版本 | `-v4.10` | 覆盖模板中的主、次版本号 |
| 指定认证数据 | `-f /etc/mentorust/data.mpf` | 独立载入 Start 和 MD5 模板，验证文件边界与属性长度 |

默认使用内置 xrgsu 模板。Unix 上会查找 `/etc/mentorust/8021x.exe`。`-f` 也接受客户端可执行文件或其所在目录。提供 MPF 时优先使用同目录 `8021x.exe` 的代码段进行 V2 校验，其次使用 MPF 内嵌代码。程序只读取 PE 数据。单个 MPF 或 PE 文件上限为 32 MiB。

`-S1` 会为内置数据选择包含服务字段的扩展模板。自定义 MPF 必须在两份模板中均包含该字段。`-q SuConfig.dat` 将本地配置解码为 UTF-8 输出，内容可能包含账号信息。

## 配置与凭据

Unix 默认读取 `/etc/mentorust.conf`，Windows 默认读取 `%APPDATA%\mentorust.conf`。`-C FILE` 指定其他路径。命令行优先于 `[Mentorust]` 配置段，未指定的字段采用内置默认值。配置使用 UTF-8，最大 64 KiB。段名和键名不区分大小写，重复键、未知键和越界参数会触发错误。

迁移旧配置时，先备份原文件，将程序配置段改为 `[Mentorust]`，并检查 `DataFile` 路径。用 `-C` 指定迁移后的文件并执行 `--check`。程序不会自动读取或覆盖旧路径下的配置。

```sh
sudo ./target/release/mentorust -n enp3s0 -a1 -S1 -w
sudo ./target/release/mentorust --check -C /etc/mentorust.conf
sudo ./target/release/mentorust
```

仅 `-w` 写回配置。该选项会保存本次使用的密码，包括从终端、`--password-stdin` 或 `--password-file FILE` 读取的密码。旧版 `Password= ` 后的空格标记可逆的 XOR/Base64 编码，文件应按明文凭据保护。Unix 写回使用同目录临时文件和原子替换，权限为 `0600`。配置须归当前有效用户或 root 所有，组和其他用户不得拥有写权限。

无人值守运行可将 `Password` 留空，通过 `--password-file` 读取受限的单行文件。账号和密码各限 64 字节。兼容参数 `-p` 会使密码出现在进程参数中。EAP-MD5 不提供服务器身份验证，适用范围限于要求该协议的可信接入网络。

## 地址管理与重连

| 配置键 | 参数 | 默认值与含义 |
| --- | --- | --- |
| `DhcpMode` | `-d` | `0` 由系统管理，`1` 首次认证后续租并再次认证，`2` 认证后续租，`3` 认证前续租 |
| `DhcpScript` | `-c` | Linux 默认 `dhclient -1`，macOS 和 Windows 使用系统 `ipconfig` |
| `IP`、`Mask` | `-i`、`-m` | 留空或由客户端执行 DHCP 时取接口值。静态掩码支持 `/0` 至 `/32`，只影响认证报文 |
| `Gateway`、`DNS` | `-g`、`-s` | 默认 `0.0.0.0`。指定网关后监测 ARP 回复中的 MAC 变化 |
| `PingHost` | `-o` | 默认关闭。指定 IPv4 地址后每分钟调用系统 `ping`，失败时重新认证 |
| `Timeout` | `-t` | `8` 秒。每个握手阶段最多发送三次 |
| `EchoInterval` | `-e` | `30` 秒。`0` 关闭定时心跳，仍响应赛尔在线请求 |
| `RestartWait` | `-r` | `15` 秒。超时或被拒绝后等待重连 |
| `MaxFail` | `-l` | 连续被拒绝 `8` 次后以非零状态退出。`0` 取消上限 |
| `DaemonMode` | `-b` | `0` 前台。Unix 支持 `1` 静默、`2` 保留输出、`3` 追加到 `/var/log/mentorust.log` |
| `ShowNotify` | `-y` | 默认 `0`。Linux 桌面可设为 `1` 至 `20` 秒，依赖 `notify-send` 和可用的会话总线 |

自定义 DHCP 命令直接启动可执行文件，参数中的 `{interface}` 会替换为所选网卡名。OpenWrt 可使用 `-c 'udhcpc -n -q -i {interface}'`。由 netifd 或 NetworkManager 管理地址时，建议保留 `-d0`。网关监测只记录地址变化，系统邻居表由操作系统管理。

## 诊断

- **`--check` 成功但无法连接**　离线检查验证配置语法和认证数据。它允许凭据为空，也不打开链路。核对接口、链路状态、组播模式及运行权限。
- **认证成功后无 IPv4 地址**　检查系统 DHCP 租约和 `DhcpMode`。认证与地址分配是两个独立步骤。
- **提示缺少心跳密钥**　服务器返回的成功帧中没有可用的锐捷密钥。本次会话停用锐捷定时心跳，仍可接收重认证请求。
- **停止或重启**　`-k` 请求当前实例注销退出，`-k1` 使用本次参数重启。由 systemd 托管的实例使用 `systemctl stop mentorust` 或 `systemctl restart mentorust`。

## 项目与许可

Mentorust 的 Rust 版由 **blueokanna** 编写，使用 [Cargo.toml](Cargo.toml) 构建。支持 EAP-MD5 和锐捷 V2，未实现 PEAP、EAP-TLS 或锐捷 V4。

[GPL-3.0-only](LICENSE) · [上游版权声明](NOTICE)

## 感谢人员

本项目感谢原所有的 **Mentohust** 创作者，这里特别感谢下面这些作者

- HustMoon <mentohust@ehust.co.cc> form HUST
- kkHAIKE <kkHAIKE@gmail.com> from XTU
- Microcai <microcaicai@gmail.com> from ZSTU
- Cheese Lee <cheeselee@126.com> from SYSU