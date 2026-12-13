# WixStone

[简体中文](README.md) · [Build and deployment](BuildGuide.md) · [Configuration](src/WixStone.conf) · [Manual](WixStone.1)

WixStone is a wired IEEE 802.1X supplicant for Ruijie and CERNET campus networks. Its desktop and command-line interfaces share a Rust engine for EAPOL discovery, Identity, EAP-MD5, client verification, keepalives, reauthentication and logoff. Linux uses `AF_PACKET` directly and needs no libpcap.

## Desktop client

The default build includes the desktop client. On Windows, run the following commands from the project directory.

```powershell
cargo build --locked --release
.\target\release\WixStone.exe --gui
```

Select the wired adapter, enter the account credentials and choose the multicast and verification modes required by the network operator. The window shows interface addresses, authentication state and the last 80 session events. Disconnecting or closing the window requests logoff. The GUI runs in the foreground (`-b0`) and leaves credentials off disk. DNS diagnostics work independently of login.

On Linux and macOS, run `./target/release/WixStone --gui` in a desktop session. For a router or server, build the CLI with `cargo build --locked --release --no-default-features`.

## First connection

Use Rust 1.95 or later. Run these commands from the repository root.

```sh
cargo build --release --locked
./target/release/WixStone --check -C src/WixStone.conf
./target/release/WixStone --list-interfaces
sudo ./target/release/WixStone -n enp3s0
```

Replace `enp3s0` with the name of the wired interface. On a host with multiple adapters, omit `-n` to select one interactively. The client prompts for missing credentials and disables password echo. `Authenticated` indicates that the authenticator accepted the session. Press `Ctrl+C` to send EAPOL-Logoff and exit.

| Platform | Ethernet backend | Runtime requirements |
| --- | --- | --- |
| Linux, OpenWrt | `AF_PACKET` raw socket | `CAP_NET_RAW` and write access to `/var/run`. Typically run as root |
| macOS | System libpcap | Access to BPF devices and write access to `/var/run` |
| Windows | [Npcap](https://npcap.com/) | Npcap libraries matching the process architecture and permission to capture packets |

On Windows, run `target\release\WixStone.exe --list-interfaces`, then `target\release\WixStone.exe -n "Ethernet"` using the adapter name from the list. Help, offline validation and interface enumeration work without Npcap.

## Authentication profiles

| Network requirement | Option | Behavior |
| --- | --- | --- |
| Standard multicast | `-a0` | Default. Sends to `01:80:c2:00:00:03` and detects CERNET from the Identity prompt |
| Ruijie multicast | `-a1` | Sends discovery frames to `01:d0:f8:00:00:03` |
| CERNET | `-a2` | Uses CERNET Identity, MD5 and keepalive formats. Requires `-Aauto -S0` and ignores Ruijie profiles |
| Automatic verification | `-Aauto` | Default. Enables V2 when code is available. Standard multicast can detect CERNET |
| Ruijie V2 | `-Av2` | Requires a usable PE or MPF code section and fails early if it is missing |
| Ruijie V3 / V4 | `-Av3` or `-Av4` | Shared digest in attribute `0x4d`. Start and Identity use a zero seed. The MD5 response uses the server's 16-byte challenge |
| Wired 1X service | `-S1` | Sets Ruijie service attribute `0x39` for accounts that require 有线1x上网 |
| Client version | `-v4.10` | Overrides the major and minor version bytes |
| Packet profile | `-f /etc/WixStone/data.mpf` | Loads separate Start and MD5 templates and checks file bounds and attribute lengths |

`-A` sets `Verification`. The independent `-v` option changes the advertised version only. Selecting an explicit Ruijie algorithm disables automatic CERNET detection. V3/V4 uses the extended template by default. Both templates in a custom MPF must provide a 128-byte `0x4d` field. Check the selection with `WixStone --check -a1 -Av4`. Local deployments may require specific service names or additional vendor extensions.

Automatic mode uses the built-in xrgsu template when no version, service or verification data is supplied. In auto and V2 modes on Unix, WixStone also looks for `/etc/WixStone/8021x.exe`. The `-f` option accepts a client executable or its directory. With an MPF file, V2 verification uses the code section of an adjacent `8021x.exe` if present, then falls back to embedded MPF code. The client reads PE data without executing the image. Each MPF or PE file is limited to 32 MiB.

`-S1` selects the extended built-in template. A custom MPF must include a service field in both templates. `-q SuConfig.dat` decodes the local file to UTF-8 on standard output. The decoded text may contain account information.

## Configuration and credentials

The default path is `/etc/WixStone.conf` on Unix and `%APPDATA%\WixStone.conf` on Windows. Use `-C FILE` to select another path. Command-line values override the `[WixStone]` section, with built-in defaults for unspecified fields. Files must be UTF-8 and no larger than 64 KiB. Section and key names are case-insensitive. Duplicate keys, unknown settings and out-of-range values produce errors.

When upgrading, back up the old configuration, rename the client section to `[WixStone]`, and check the `DataFile` path. Validate the migrated file with `--check -C FILE`. The client leaves the old default location untouched.

```sh
sudo ./target/release/WixStone -n enp3s0 -a1 -S1 -w
sudo ./target/release/WixStone --check -C /etc/WixStone.conf
sudo ./target/release/WixStone
```

`-w` explicitly saves the effective password, including credentials read from the terminal, `--password-stdin` or `--password-file FILE`. A space immediately after `Password=` marks the legacy reversible XOR/Base64 format. Protect the file as a plaintext credential. On Unix the client writes a temporary file in the same directory, sets mode `0600` and atomically replaces the destination. The configuration must belong to root or the effective user and must not be writable by the group or other users.

For unattended operation, leave `Password` empty and pass a private single-line file with `--password-file`. Usernames and passwords are each limited to 64 bytes. The legacy `-p` flag exposes the password in process arguments. EAP-MD5 lacks server authentication. Use it only on trusted access networks that require this method.

## IPv4, IPv6 and DNS

`--list-interfaces` shows the link state and selected IP addresses. `0.0.0.0` and `::` indicate missing addresses. Ethernet authentication can complete before address assignment. WixStone refreshes the adapter every ten seconds and uses updated addresses in subsequent authentication exchanges. The extended Ruijie template carries link-local IPv6 addresses in `0x36` and `0x38` and a unicast address in `0x4e`, preferring global unicast. The short and CERNET templates retain their existing layouts.

The OS manages IPv6 through SLAAC, DHCPv6 or static configuration. Client-triggered DHCP renewal covers IPv4 only. Leave `DNS` and `DNS6` blank to use the system resolver, including local hosts and search policies. With explicit servers, WixStone queries only those servers for A and AAAA in parallel, retries truncated UDP replies over TCP and enforces an eight-second deadline. Either transport family can carry both record types. An IPv4 resolver is also advertised in the four-byte Ruijie DNS field. System DNS settings remain unchanged.

```sh
WixStone --list-interfaces
WixStone --resolve localhost
WixStone --resolve "$CAMPUS_HOST" --dns "$CAMPUS_DNS4" --dns6 "$CAMPUS_DNS6"
```

Set the variables to the hostname and resolver addresses supplied by the network operator. Either server option can be omitted. IP literals are returned directly, so use a hostname to test DNS. Verify authentication, address assignment and resolution separately. DNS and `ping` use system routing on multi-adapter hosts.

## Address management and reconnects

| Setting | Option | Default and behavior |
| --- | --- | --- |
| `DhcpMode` | `-d` | `0` system-managed, `1` renew after the first login and reauthenticate, `2` renew after login, `3` renew before login |
| `DhcpScript` | `-c` | Linux uses `dhclient -1` by default. macOS and Windows use their system `ipconfig` |
| `IP`, `Mask` | `-i`, `-m` | Use the interface values when blank or when the client runs DHCP. Static masks from `/0` through `/32` affect authentication frames only |
| `Gateway` | `-g` | `0.0.0.0`. An IPv4 gateway enables monitoring for MAC changes in ARP replies |
| `DNS`, `DNS6` | `-s`, `--dns6` | `DNS` accepts either family. For two servers, supply IPv4 in `DNS` and unscoped IPv6 unicast in `DNS6` |
| `PingHost` | `-o` | Disabled by default. Accepts a hostname or IP address. Each minute, probe one address and try the other available family on failure. Failed probes trigger reauthentication. DNS errors retry at the next interval |
| `Timeout` | `-t` | `8` seconds per attempt, up to three transmissions per handshake phase |
| `EchoInterval` | `-e` | `30` seconds. `0` disables the periodic timer. CERNET keepalive requests still receive replies |
| `RestartWait` | `-r` | `15` seconds after a timeout or rejection |
| `MaxFail` | `-l` | Exit with an error after `8` consecutive rejections. `0` removes the limit |
| `DaemonMode` | `-b` | `0` foreground. Unix also supports `1` silent, `2` retain output and `3` append to `/var/log/WixStone.log` |
| `ShowNotify` | `-y` | `0` by default. Set `1` to `20` seconds for Linux desktop notifications with `notify-send` and a session bus |

WixStone launches custom DHCP programs directly. It replaces `{interface}` in arguments with the selected interface name. On OpenWrt, `-c 'udhcpc -n -q -i {interface}'` selects the BusyBox client. Keep `-d0` if netifd or NetworkManager already manages the address. Gateway monitoring logs changes and leaves the neighbor table under operating system control.

## Diagnostics

- **Offline checks pass but login fails.** `--check` validates configuration syntax and profile data. It accepts missing credentials and never opens a capture device. Verify the adapter, link state, multicast mode and permissions.
- **Login succeeds without an IPv4 address.** Check the DHCP lease and `DhcpMode`. The network assigns an address separately from the 802.1X exchange.
- **Missing heartbeat key.** The success frame contained no usable Ruijie key. The client disables periodic Ruijie heartbeats for that session and continues to accept reauthentication requests.
- **Stop or restart.** `-k` requests a graceful shutdown. `-k1` restarts with the supplied settings. For a systemd-managed client, use `systemctl stop WixStone` or `systemctl restart WixStone`.

## Project and license

**blueokanna** wrote the Rust implementation of WixStone. [Cargo.toml](Cargo.toml) defines the build. The client supports EAP-MD5. PEAP and EAP-TLS are unsupported. The V3/V4 digest was checked offline against a [pinned MiniEAP revision](https://github.com/updateing/minieap/tree/983fd4a5851d4a344fab92666c5cdb83f26b2294).

[GPL-3.0-only](LICENSE) · [Upstream copyright notice](NOTICE)

## Acknowledgments

Thanks to the original **HustMoon Studio** team and the following contributors.

- HustMoon from HUST
- kkHAIKE <kkHAIKE@gmail.com> from XTU
- Microcai <microcaicai@gmail.com> from ZSTU
- Cheese Lee <cheeselee@126.com> from SYSU