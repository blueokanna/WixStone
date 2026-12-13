# Build and deployment

[中文使用手册](README.md) · [English reference](README.en.md)

## Toolchain

Use Rust 1.95 or later with Cargo and the native linker for the target. Linux distributions typically provide the linker in `build-essential` or `gcc`. Windows MSVC builds require the Visual Studio C++ build tools and Windows SDK. macOS builds require Xcode Command Line Tools. Packet capture permissions are needed only when opening a live session.

```sh
rustup component add rustfmt clippy
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked --all-targets
cargo build --release --locked
```

The native release binary is `target/release/WixStone` or `target\release\WixStone.exe`. The lockfile pins dependencies. For offline builds, run `cargo fetch --locked` while online and add `--offline` to the build command on the same host.

The default `gui` feature builds one executable with both interfaces. Launching without arguments opens a window on Windows and in Linux X11 or Wayland sessions. Linux uses the terminal when both display variables are empty. Use `WixStone --cli` for a terminal session and `WixStone --gui -C client.conf` to load a specific GUI configuration. Diagnostic commands such as `--check` keep their standard streams. The GUI needs an OpenGL driver. Chinese text uses Microsoft YaHei, PingFang or Noto Sans CJK when available. The fallback language is English. Live sessions require the same capture and session-lock permissions in either interface. Windows requires [Npcap](https://npcap.com/#download) for packet I/O.

The GUI saves just `light`, `dark` or `amoled` when the user selects a theme. The preference file is `%APPDATA%\WixStone\theme` on Windows, `~/Library/Application Support/WixStone/theme` on macOS and `$XDG_CONFIG_HOME/WixStone/theme` on Linux (default `~/.config/WixStone/theme`). Delete it to restore the light theme. A missing or invalid preference leaves sign-in available. If the directory is read-only, theme changes last for the current session.

For system services and headless machines, omit desktop dependencies.

```sh
cargo clippy --locked --no-default-features --all-targets -- -D warnings
cargo test --locked --no-default-features --all-targets
cargo build --locked --release --no-default-features
```

Both builds use the same executable name. Use separate `--target-dir` paths to retain both. CI tests Rust 1.95.0 on Linux and stable Rust on Linux, macOS and Windows. To check the minimum supported version locally, run `rustup toolchain install 1.95.0 --profile minimal` and `cargo +1.95.0 test --locked --all-targets`.

## Windows driver deployment

Both Windows builds support `WixStone.exe --system-lan -n "Ethernet"` with an existing wired 802.1X profile and no Npcap. This calls [Windows Wired AutoConfig](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-lan) on one physical adapter, without forwarding application credentials. The GUI-enabled executable can request approval to start `dot3svc`. For a headless deployment, start that service separately. Check the actual authentication result in Windows. The command exits once Windows processes the reconnect request.

The desktop opens in **WixStone direct** even on machines without a driver. Direct Ruijie and CERNET packet I/O on Windows requires the [Npcap filter driver and libraries](https://npcap.com/guide/npcap-internals.html). The Rust client loads the system Npcap library at runtime and checks its identity with [`pcap_lib_version`](https://npcap.com/guide/npcap-devguide.html). Only the Windows GUI provides **Enable Npcap**. Downloads and signature checks can be cancelled before the handoff to Windows. Administrator approval applies to the installer or the service start operation. WixStone stays at its original privilege level and waits for an explicit sign-in after setup. The CLI requires an existing Npcap installation for direct sessions.

The standard build contains no Npcap binaries. After the user requests setup it looks for `npcap-1.90.exe` beside `WixStone.exe`, then uses HTTPS on `npcap.com` if the file is absent. A local package must match the same pinned SHA-256 digest as the download. Authenticode verification uses cached trust information for offline packages. A machine missing a required trust anchor may need connectivity before setup. Review the [Npcap license](https://github.com/nmap/npcap/blob/master/LICENSE) before use.

To verify the download, signature and temporary file handling without launching setup, run this test on Windows with internet access.

```powershell
cargo test --locked --bin WixStone -- --ignored --exact platform::npcap::installer::tests::verify_public_download_and_offline_copy
```

### Licensed offline builds

Bundling a driver requires appropriate [Npcap OEM redistribution rights](https://npcap.com/oem/redist.html). Keep the licensed installer outside the source tree and provide its absolute path and independently verified SHA-256 digest as build inputs. Use the following command in a PowerShell session with those variables set. The explicit compiler flag limits embedding to the selected binary, including when CI builds all Cargo features.

```powershell
if (!(Test-Path -LiteralPath $env:WIXSTONE_NPCAP_OEM_INSTALLER -PathType Leaf)) { throw 'Set WIXSTONE_NPCAP_OEM_INSTALLER' }
if ($env:WIXSTONE_NPCAP_OEM_SHA256 -notmatch '^[0-9A-Fa-f]{64}$') { throw 'Set WIXSTONE_NPCAP_OEM_SHA256' }
if ((Get-FileHash -LiteralPath $env:WIXSTONE_NPCAP_OEM_INSTALLER -Algorithm SHA256).Hash -ne $env:WIXSTONE_NPCAP_OEM_SHA256) { throw 'Installer digest mismatch' }
cargo rustc --locked --release --bin WixStone -- --cfg wixstone_npcap_oem
```

The licensed build verifies the embedded package before requesting elevation. Only this build passes the OEM silent installation option after the user clicks **Enable Npcap**. Windows may still require administrator approval or a restart. Keep licensed binaries and build caches out of public artifacts.

## Linux installation

Install the binary and manual as root. Create a configuration only on first installation. Preserve any existing credentials when upgrading.

```sh
sudo install -Dm755 target/release/WixStone /usr/local/bin/WixStone
sudo install -Dm644 WixStone.1 /usr/local/share/man/man1/WixStone.1
sudo test -e /etc/WixStone.conf || sudo install -m600 src/WixStone.conf /etc/WixStone.conf
sudo /usr/local/bin/WixStone --check -C /etc/WixStone.conf
/usr/local/bin/WixStone --list-interfaces
```

Start a foreground session with the selected interface. To persist interactive credentials, use `sudo /usr/local/bin/WixStone -n enp3s0 -w`. Once `Authenticated` appears, press `Ctrl+C` before starting a managed service. The INI password format is reversible. Keep the file private.

### systemd

The supplied [unit](packaging/WixStone.service) runs `WixStone --cli` in the foreground with `CAP_NET_RAW`. It explicitly selects `-d0` for system-managed addressing. Configure `Username`, `Nic` and credentials before enabling it. The unit has no terminal, masks home directories and restarts only after abnormal termination. A deliberate exit at `MaxFail` ends the service.

```sh
sudo install -m644 packaging/WixStone.service /etc/systemd/system/WixStone.service
sudo systemctl daemon-reload
sudo systemctl enable --now WixStone.service
sudo journalctl -u WixStone.service -f
```

For a separate credential file, leave `Password` empty and use `sudo systemctl edit WixStone` to replace the service command. Provision `/etc/WixStone.password` as a root-owned, mode `0600` file containing a single password line.

```ini
[Service]
ExecStart=
ExecStart=/usr/local/bin/WixStone --cli -C /etc/WixStone.conf -b0 -d0 --password-file /etc/WixStone.password
```

### OpenWrt and other musl targets

Select the Rust target matching the device ABI. The commands below produce independent x86-64 and AArch64 binaries using Rust's bundled linker and self-contained musl libraries.

```sh
rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl
cargo build --release --locked --no-default-features --target x86_64-unknown-linux-musl \
  --config 'target.x86_64-unknown-linux-musl.linker="rust-lld"'
cargo build --release --locked --no-default-features --target aarch64-unknown-linux-musl \
  --config 'target.aarch64-unknown-linux-musl.linker="rust-lld"'
```

Each binary resides in `target/<target>/release/WixStone`. Check the router's CPU architecture and ABI before deployment. Select the Ethernet or VLAN network device that exposes untagged EAPOL to the application. On systems managed by netifd, keep `DhcpMode=0`. If WixStone manages a lease, set `DhcpScript=udhcpc -n -q -i {interface}` and select the required DHCP phase. A custom command runs directly with the client's privileges. Use an absolute executable path or the supported Unix names `dhclient` and `udhcpc`. No shell expands pipes, redirects or variables.

## Verification scope

The offline suite covers complete Start frames, both MD5 variants, V2 verification, V3/V4 reference digests for 256 challenges, address changes, heartbeat counters, retransmission limits, DHCP transitions, input truncation and configuration persistence. DNS tests use IPv4 and IPv6 loopback sockets on ephemeral ports. They exercise interface binding, A and AAAA answers, duplicate records, single-family answers and TCP retry after UDP truncation.

The Linux packet test creates a veth pair and a second route in a private network namespace. It checks that an unbound socket follows the new default route while an interface-bound socket retains its original source address. It then tests EAPOL delivery and reopening after a link interruption. CI runs it separately with elevated privileges and `iproute2`. Ordinary test runs skip this test.

On a network that permits concurrent connections, verify Ethernet authentication first. Look up a campus destination on the Network tab before and after connecting Wi-Fi. Compare the system source addresses and repeat the lookup with `--resolve HOST -n INTERFACE --dns SERVER` using a campus resolver. Check for uninterrupted heartbeats in the direct session. For a Windows profile, check the Ethernet status in Windows after submitting the request.

For deployment verification, confirm the adapter name and link state, validate the intended configuration with `--check`, then run in the foreground. Confirm server acceptance, the expected IPv4 and IPv6 addresses in `--list-interfaces`, and DNS answers for a known campus host via `--resolve`. Verify connectivity across multiple heartbeat intervals and graceful logoff. Record the platform, client version, mode and sanitized error text for diagnosis. Exclude credentials and packet contents from issue reports.
