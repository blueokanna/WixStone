# Mentorust

[简体中文](README.md) · [Build and deployment](BuildGuide.md) · [Configuration](src/mentorust.conf) · [Manual](mentorust.1)

Mentorust is a wired IEEE 802.1X supplicant for Ruijie and CERNET campus networks. The Rust client handles EAPOL discovery, Identity, EAP-MD5, Ruijie V2 client verification, keepalives, reauthentication and logoff. Linux uses `AF_PACKET` directly and has no build-time or runtime dependency on libpcap.

## First connection

Use Rust 1.95 or later. Run these commands from the repository root.

```sh
cargo build --release --locked
./target/release/mentorust --check -C src/mentorust.conf
./target/release/mentorust --list-interfaces
sudo ./target/release/mentorust -n enp3s0
```

Replace `enp3s0` with the name of the wired interface. On a host with multiple adapters, omit `-n` to select one interactively. The client prompts for missing credentials and disables password echo. `Authenticated` indicates that the authenticator accepted the session. Press `Ctrl+C` to send EAPOL-Logoff and exit.

| Platform | Ethernet backend | Runtime requirements |
| --- | --- | --- |
| Linux, OpenWrt | `AF_PACKET` raw socket | `CAP_NET_RAW` and write access to `/var/run`. Typically run as root |
| macOS | System libpcap | Access to BPF devices and write access to `/var/run` |
| Windows | [Npcap](https://npcap.com/) | Npcap libraries matching the process architecture and permission to capture packets |

On Windows, run `target\release\mentorust.exe --list-interfaces`, then `target\release\mentorust.exe -n "Ethernet"` using the adapter name from the list. Help, offline validation and interface enumeration work without Npcap.

## Authentication profiles

| Network requirement | Option | Behavior |
| --- | --- | --- |
| Standard multicast | `-a0` | Default. Sends to `01:80:c2:00:00:03` and detects CERNET from the Identity prompt |
| Ruijie multicast | `-a1` | Sends discovery frames to `01:d0:f8:00:00:03` |
| CERNET | `-a2` | Uses CERNET Identity, MD5 and keepalive formats |
| Wired 1X service | `-S1` | Sets Ruijie service attribute `0x39` for accounts that require 有线1x上网 |
| Client version | `-v4.10` | Overrides the major and minor version bytes |
| Packet profile | `-f /etc/mentorust/data.mpf` | Loads separate Start and MD5 templates and checks file bounds and attribute lengths |

The default profile uses the built-in xrgsu template. On Unix, Mentorust also looks for `/etc/mentorust/8021x.exe`. The `-f` option accepts a client executable or its directory. With an MPF file, V2 verification uses the code section of an adjacent `8021x.exe` if present, then falls back to embedded MPF code. The client reads PE data without executing the image. Each MPF or PE file is limited to 32 MiB.

`-S1` selects the extended built-in template. A custom MPF must include a service field in both templates. `-q SuConfig.dat` decodes the local file to UTF-8 on standard output. The decoded text may contain account information.

## Configuration and credentials

The default path is `/etc/mentorust.conf` on Unix and `%APPDATA%\mentorust.conf` on Windows. Use `-C FILE` to select another path. Command-line values override the `[Mentorust]` section, with built-in defaults for unspecified fields. Files must be UTF-8 and no larger than 64 KiB. Section and key names are case-insensitive. Duplicate keys, unknown settings and out-of-range values produce errors.

When upgrading, back up the old configuration, rename the client section to `[Mentorust]`, and check the `DataFile` path. Validate the migrated file with `--check -C FILE`. The client leaves the old default location untouched.

```sh
sudo ./target/release/mentorust -n enp3s0 -a1 -S1 -w
sudo ./target/release/mentorust --check -C /etc/mentorust.conf
sudo ./target/release/mentorust
```

`-w` explicitly saves the effective password, including credentials read from the terminal, `--password-stdin` or `--password-file FILE`. A space immediately after `Password=` marks the legacy reversible XOR/Base64 format. Protect the file as a plaintext credential. On Unix the client writes a temporary file in the same directory, sets mode `0600` and atomically replaces the destination. The configuration must belong to root or the effective user and must not be writable by the group or other users.

For unattended operation, leave `Password` empty and pass a private single-line file with `--password-file`. Usernames and passwords are each limited to 64 bytes. The legacy `-p` flag exposes the password in process arguments. EAP-MD5 lacks server authentication. Use it only on trusted access networks that require this method.

## Address management and reconnects

| Setting | Option | Default and behavior |
| --- | --- | --- |
| `DhcpMode` | `-d` | `0` system-managed, `1` renew after the first login and reauthenticate, `2` renew after login, `3` renew before login |
| `DhcpScript` | `-c` | Linux uses `dhclient -1` by default. macOS and Windows use their system `ipconfig` |
| `IP`, `Mask` | `-i`, `-m` | Use the interface values when blank or when the client runs DHCP. Static masks from `/0` through `/32` affect authentication frames only |
| `Gateway`, `DNS` | `-g`, `-s` | `0.0.0.0`. A configured gateway enables monitoring for MAC changes in ARP replies |
| `PingHost` | `-o` | Disabled by default. With an IPv4 target, run `ping` once a minute and reauthenticate on failure |
| `Timeout` | `-t` | `8` seconds per attempt, up to three transmissions per handshake phase |
| `EchoInterval` | `-e` | `30` seconds. `0` disables the periodic timer. CERNET keepalive requests still receive replies |
| `RestartWait` | `-r` | `15` seconds after a timeout or rejection |
| `MaxFail` | `-l` | Exit with an error after `8` consecutive rejections. `0` removes the limit |
| `DaemonMode` | `-b` | `0` foreground. Unix also supports `1` silent, `2` retain output and `3` append to `/var/log/mentorust.log` |
| `ShowNotify` | `-y` | `0` by default. Set `1` to `20` seconds for Linux desktop notifications with `notify-send` and a session bus |

Mentorust launches custom DHCP programs directly. It replaces `{interface}` in arguments with the selected interface name. On OpenWrt, `-c 'udhcpc -n -q -i {interface}'` selects the BusyBox client. Keep `-d0` if netifd or NetworkManager already manages the address. Gateway monitoring logs changes and leaves the neighbor table under operating system control.

## Diagnostics

- **Offline checks pass but login fails.** `--check` validates configuration syntax and profile data. It accepts missing credentials and never opens a capture device. Verify the adapter, link state, multicast mode and permissions.
- **Login succeeds without an IPv4 address.** Check the DHCP lease and `DhcpMode`. The network assigns an address separately from the 802.1X exchange.
- **Missing heartbeat key.** The success frame contained no usable Ruijie key. The client disables periodic Ruijie heartbeats for that session and continues to accept reauthentication requests.
- **Stop or restart.** `-k` requests a graceful shutdown. `-k1` restarts with the supplied settings. For a systemd-managed client, use `systemctl stop mentorust` or `systemctl restart mentorust`.

## Project and license

**blueokanna** wrote the Rust implementation of Mentorust. [Cargo.toml](Cargo.toml) defines the build. This version supports EAP-MD5 and Ruijie V2. PEAP, EAP-TLS and Ruijie V4 are unsupported.

[GPL-3.0-only](LICENSE) · [Upstream copyright notice](NOTICE)

## Acknowledgments

This project would like to thank all the original creators of **Mentohust**, with special thanks to the following contributors:

- HustMoon <mentohust@ehust.co.cc> from HUST
- kkHAIKE <kkHAIKE@gmail.com> from XTU
- Microcai <microcaicai@gmail.com> from ZSTU
- Cheese Lee <cheeselee@126.com> from SYSU