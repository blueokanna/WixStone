# WixStone

[简体中文](README.md) · [Build and deployment](BuildGuide.md) · [Configuration](src/WixStone.conf) · [Manual](WixStone.1)

WixStone is a wired IEEE 802.1X supplicant for Ruijie and CERNET campus networks. Its desktop and command-line interfaces share a Rust engine for EAPOL discovery, Identity, EAP-MD5, client verification, keepalives, reauthentication and logoff. Linux uses `AF_PACKET` directly and needs no libpcap.

## Desktop client

Double-click `WixStone.exe` to open **WixStone direct**. Select the wired adapter, enter your campus account and password, then click **Connect**. The sign-in form is available even before driver setup.

- **First connection** on Windows requires the [Npcap driver](https://npcap.com/guide/npcap-internals.html) for Ruijie and CERNET frames. Click **Enable Npcap** to use the official installer. You can cancel during download and verification. Once the Windows prompt appears, follow the system prompts. For an installed but stopped driver, use **Start Npcap**. WixStone checks readiness and refreshes the adapters. It keeps your input in memory and waits for you to click **Connect**. Setup never receives credentials.
- **Windows 802.1X** is an optional mode for an existing wired profile without Npcap. Select the physical Ethernet adapter and click **Reconnect via Windows**. Windows manages credentials, certificates and the connection. If Wired AutoConfig (`dot3svc`) is stopped, the app requests approval to start it without changing its startup type. **Requested** means Windows accepted the command. Check the result in Windows Ethernet settings. Closing WixStone leaves the system connection running. Avoid running two supplicants on the same adapter.

If the campus network blocks internet access before sign-in, download `npcap-1.90.exe` from the [official archive](https://npcap.com/dist/) in advance. Place it beside `WixStone.exe` and open WixStone or refresh the adapters. The standard build prefers this file and downloads directly from npcap.com only when it is absent. Both paths require the pinned SHA-256 digest and a valid Windows signature. If verification fails, check the log, remove the invalid file and refresh. The standard build excludes the driver under the [Npcap license](https://github.com/nmap/npcap/blob/master/LICENSE).

```powershell
cargo build --locked --release
.\target\release\WixStone.exe
```

On Linux, starting without arguments opens the window when `DISPLAY` or `WAYLAND_DISPLAY` is set and uses the terminal otherwise. Use `--cli` to force terminal mode. With arguments, commands run in the terminal unless you pass `--gui`, as in `WixStone --gui -C client.conf`. On macOS, use `--gui` to open the window. For a router or server, build the CLI with `cargo build --locked --release --no-default-features`.

- **Connect** uses the configured interface or prefers an active physical Ethernet adapter. In direct mode, enter your credentials and press Enter or Connect. Verification is automatic. Editing the account or switching to Windows 802.1X clears the loaded password.
- **Network** separates IPv4 and IPv6 addresses and offers DNS lookups without authentication or a capture driver.
- **Settings** includes **Appearance**. Use this section or the half-circle button in the top right to switch between Light (the initial theme), Dark and pure-black AMOLED without interrupting authentication. A separate preference file stores only the theme name. The remaining settings cover multicast, service, client data, IPv4 renewal and DNS overrides. The GUI runs in the foreground (`-b0`) and leaves the authentication configuration unchanged.
- **Log** shows up to 80 recent session events, including the loaded profile and CERNET detection. In direct mode, disconnecting or closing the window requests logoff.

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
| Windows 802.1X | Wired AutoConfig | A compatible Windows wired profile |
| Windows direct | [Npcap](https://npcap.com/) | Npcap libraries matching the process architecture and permission to capture packets |

Run `WixStone.exe --list-interfaces` to find the adapter name. Use `WixStone.exe --system-lan -n "Ethernet"` for the Windows profile or `WixStone.exe -n "Ethernet"` for direct mode. `--system-lan` issues a single reconnect request for the named interface and skips the WixStone configuration and password. Headless builds require `dot3svc` to be running.

## Authentication profiles

| Network requirement | Option | Behavior |
| --- | --- | --- |
| Standard multicast | `-a0` | Default. Sends to `01:80:c2:00:00:03` and detects CERNET from the Identity prompt |
| Ruijie multicast | `-a1` | Sends discovery frames to `01:d0:f8:00:00:03` |
| CERNET | `-a2` | Uses CERNET Identity, MD5 and keepalive formats. Requires `-Aauto -S0` and ignores Ruijie profiles |
| Automatic verification | `-Aauto` | Default. Selects V2 with usable code and a `0x17` response field, otherwise prefers dynamic V3/V4 when both templates have `0x4d` |
| Static compatibility | `-Alegacy` | Preserves static verification fields. Uses the short xrgsu template without a version, service or external profile |
| Ruijie V2 | `-Av2` | Requires a usable PE or MPF code section and fails early if it is missing |
| Ruijie V3 / V4 | `-Av3` or `-Av4` | Shared digest in attribute `0x4d`. Start and Identity use a zero seed. The MD5 response uses the server's 16-byte challenge |
| Wired 1X service | `-S1` | Sets Ruijie service attribute `0x39` for accounts that require 有线1x上网 |
| Client version | `-v4.10` | Overrides the major and minor version bytes |
| Packet profile | `-f /etc/WixStone/data.mpf` | Loads separate Start and MD5 templates and checks file bounds and attribute lengths |

Run `WixStone --check` to see the selected profile offline. The built-in extended template defaults to V3/V4. Auto keeps an older MPF static if there is no code and both templates omit `0x4d`. V3/V4 needs one 128-byte `0x4d` field in each template. Missing or malformed fields fail validation before transmission.

A standard EAP-MD5 challenge cannot identify a Ruijie version or service name. `-A` sets `Verification` and `-v` sets the advertised version. In standard multicast mode, automatic verification recognizes the CERNET `User name` prompt only on the initial Identity request. The choice is stable throughout the exchange. Retransmissions reuse the response and never cycle through algorithms. An explicit Ruijie verification mode disables automatic CERNET detection.

In auto and V2 modes on Unix, WixStone also looks for `/etc/WixStone/8021x.exe`. The `-f` option accepts a client executable or its directory. With an MPF file, V2 verification uses the code section of an adjacent `8021x.exe` if present, then falls back to embedded MPF code. The client reads PE data without executing the image. Each MPF or PE file is limited to 32 MiB.

`-S1` selects the extended built-in template. A custom MPF must include a service field in both templates. `-q SuConfig.dat` decodes the local file to UTF-8 on standard output. The decoded text may contain account information.

## Configuration and credentials

The default path is `/etc/WixStone.conf` on Unix and `%APPDATA%\WixStone.conf` on Windows. Use `-C FILE` to select another path. Command-line values override the `[WixStone]` section, with built-in defaults for unspecified fields. Files must be UTF-8 and no larger than 64 KiB. Section and key names are case-insensitive. Duplicate keys, unknown settings and out-of-range values produce errors.

When upgrading, back up the old configuration, rename the client section to `[WixStone]`, and check the `DataFile` path. Validate the migrated file with `--check -C FILE`. The client leaves the old default location untouched.

```sh
sudo ./target/release/WixStone -n enp3s0 -a1 -S1 -w
sudo ./target/release/WixStone --check -C /etc/WixStone.conf
sudo ./target/release/WixStone --cli
```

`-w` explicitly saves the effective password, including credentials read from the terminal, `--password-stdin` or `--password-file FILE`. A space immediately after `Password=` marks the legacy reversible XOR/Base64 format. Protect the file as a plaintext credential. On Unix the client writes a temporary file in the same directory, sets mode `0600` and atomically replaces the destination. The configuration must belong to root or the effective user and must not be writable by the group or other users.

For unattended operation, leave `Password` empty and pass a private single-line file with `--password-file`. Usernames and passwords are each limited to 64 bytes. The legacy `-p` flag exposes the password in process arguments. EAP-MD5 lacks server authentication. Use it only on trusted access networks that require this method.

## IPv4, IPv6 and DNS

`--list-interfaces` shows the link state and selected IP addresses. `0.0.0.0` and `::` indicate missing addresses. Ethernet authentication can complete before address assignment. Direct mode refreshes the adapter every five seconds and uses updated addresses in subsequent authentication exchanges. The extended Ruijie template carries link-local IPv6 addresses in `0x36` and `0x38` and a unicast address in `0x4e`, preferring global unicast. The short and CERNET templates retain their existing layouts.

The OS manages IPv6 through SLAAC, DHCPv6 or static configuration. Client-triggered DHCP renewal covers IPv4 only. Leave `DNS` and `DNS6` blank to use the system resolver, including local hosts and search policies. With explicit servers, WixStone queries only those servers for A and AAAA in parallel, retries truncated UDP replies over TCP and enforces an eight-second deadline. Either transport family can carry both record types. An IPv4 resolver is also advertised in the four-byte Ruijie DNS field. System DNS settings remain unchanged.

```sh
WixStone --list-interfaces
WixStone --resolve localhost
WixStone --resolve "$CAMPUS_HOST" --dns "$CAMPUS_DNS4" --dns6 "$CAMPUS_DNS6"
```

Set the variables to the hostname and resolver addresses supplied by the network operator. Either server option can be omitted. Add `-n enp3s0` to test custom DNS from that interface. IP literals are returned directly, so use a hostname to test DNS.

### Ethernet and Wi-Fi together

Direct mode manages one Ethernet session while the OS manages Wi-Fi. The Connect and Network tabs refresh idle adapter status every three seconds. Direct sessions track the interface index and MAC address. Changes to IP addresses or the order and number of other adapters leave the session running. If the cable is unplugged at startup or during lease renewal, WixStone waits for the same adapter and repeats authentication and IPv4 renewal in the configured order. If a reinserted adapter receives a new index, cancel the session and select it again.

- Direct session probes and desktop lookups bind custom DNS over UDP and TCP to the selected adapter and source address. Servers without a usable source address are skipped. If none remain, the lookup reports an error. Loopback resolvers stay local. System DNS follows OS policy.
- Enter a campus hostname or IP on the Network tab to see the system source address for the first eligible target in each family. This reflects ordinary UDP route selection. If access changes after joining Wi-Fi while Ethernet stays authenticated, check the source addresses, route priorities and campus DNS. WixStone leaves routing priorities and other adapters unchanged.
- `Disconnected by authenticator` indicates a disconnect from the session's authentication peer. Check with the network operator if campus policy restricts concurrent connections.

## Address management and reconnects

| Setting | Option | Default and behavior |
| --- | --- | --- |
| `DhcpMode` | `-d` | `0` system-managed, `1` renew after the first login and reauthenticate, `2` renew after login, `3` renew before login |
| `DhcpScript` | `-c` | Linux uses `dhclient -1` by default. macOS and Windows use their system `ipconfig` |
| `IP`, `Mask` | `-i`, `-m` | Use the interface values when blank or when the client runs DHCP. Static masks from `/0` through `/32` affect authentication frames only |
| `Gateway` | `-g` | `0.0.0.0`. An IPv4 gateway enables monitoring for MAC changes in ARP replies |
| `DNS`, `DNS6` | `-s`, `--dns6` | `DNS` accepts either family. For two servers, supply IPv4 in `DNS` and unscoped IPv6 unicast in `DNS6` |
| `PingHost` | `-o` | Disabled by default. Probe a hostname or IP once a minute using the selected adapter or its source address. Try the other available family on failure. Log unsuccessful probes and DNS errors and retry next interval without restarting authentication |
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