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

The default `gui` feature includes the native desktop client. Launch it with `WixStone --gui` in a graphical session with an OpenGL driver. Linux supports X11 and Wayland. Chinese UI text uses Microsoft YaHei, PingFang or Noto Sans CJK when the corresponding system font is available. The fallback language is English. Live sessions require the same capture and session-lock permissions in either interface. Windows requires [Npcap](https://npcap.com/) for packet I/O.

For system services and headless machines, omit desktop dependencies.

```sh
cargo clippy --locked --no-default-features --all-targets -- -D warnings
cargo test --locked --no-default-features --all-targets
cargo build --locked --release --no-default-features
```

Both builds use the same executable name. Use separate `--target-dir` paths to retain both. CI tests Rust 1.95.0 on Linux and stable Rust on Linux, macOS and Windows. To check the minimum supported version locally, run `rustup toolchain install 1.95.0 --profile minimal` and `cargo +1.95.0 test --locked --all-targets`.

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

The supplied [unit](packaging/WixStone.service) runs the client in the foreground with `CAP_NET_RAW`. It explicitly selects `-d0` for system-managed addressing. Configure `Username`, `Nic` and credentials before enabling it. The unit has no terminal, masks home directories and restarts only after abnormal termination. A deliberate exit at `MaxFail` ends the service.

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
ExecStart=/usr/local/bin/WixStone -C /etc/WixStone.conf -b0 -d0 --password-file /etc/WixStone.password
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

The offline suite covers complete Start frames, both MD5 variants, V2 verification, V3/V4 reference digests for 256 challenges, address changes, heartbeat counters, retransmission limits, DHCP transitions, input truncation and configuration persistence. DNS tests use IPv4 and IPv6 loopback sockets on ephemeral ports. They exercise A and AAAA answers, duplicate records, single-family answers and TCP retry after UDP truncation. The Linux packet test creates a private network namespace and a veth pair in Rust. CI runs it separately with elevated privileges and `iproute2`. Ordinary test runs skip this test. These checks do not establish compatibility with a particular campus deployment.

For deployment verification, confirm the adapter name and link state, validate the intended configuration with `--check`, then run in the foreground. Confirm server acceptance, the expected IPv4 and IPv6 addresses in `--list-interfaces`, and DNS answers for a known campus host via `--resolve`. Verify connectivity across multiple heartbeat intervals and graceful logoff. Record the platform, client version, mode and sanitized error text for diagnosis. Exclude credentials and packet contents from issue reports.
