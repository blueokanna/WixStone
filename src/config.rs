#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use clap::{Arg, ArgAction, ArgMatches, Command, value_parser};
use zeroize::Zeroizing;

use crate::profile::{Profile, Verification};
use crate::protocol::Mode;

const PASSWORD_MASK: &[u8] =
    b"~!:?$*<(qw2e5o7i8x12c6m67s98w43d2l45we82q3iuu1z4xle23rt4oxclle34e54u6r8m";
const CONFIG_LIMIT: u64 = 64 * 1024;
const SECTION: &str = "[WixStone]";
const FIELDS: &[(&str, char, &str, &str)] = &[
    ("Username", 'u', "username", "Account name"),
    (
        "Password",
        'p',
        "password",
        "Legacy inline password (visible to other processes)",
    ),
    ("Nic", 'n', "interface", "Ethernet interface name"),
    (
        "IP",
        'i',
        "ip",
        "IPv4 address advertised for static configuration",
    ),
    ("Mask", 'm', "mask", "IPv4 netmask"),
    (
        "Gateway",
        'g',
        "gateway",
        "IPv4 gateway to advertise and monitor",
    ),
    (
        "DNS",
        's',
        "dns",
        "Resolver address (IPv4 is also advertised to Ruijie)",
    ),
    ("DNS6", '6', "dns6", "IPv6 resolver address"),
    (
        "PingHost",
        'o',
        "ping-host",
        "Diagnostic ping on the selected interface, without restarting authentication (0.0.0.0 disables)",
    ),
    (
        "Timeout",
        't',
        "timeout",
        "Seconds per handshake attempt [8]",
    ),
    (
        "EchoInterval",
        'e',
        "echo-interval",
        "Seconds between heartbeats [30], 0 disables timer",
    ),
    (
        "RestartWait",
        'r',
        "restart-wait",
        "Seconds before reconnecting [15]",
    ),
    (
        "MaxFail",
        'l',
        "max-fail",
        "Consecutive rejections before exit [8], 0 unlimited",
    ),
    (
        "StartMode",
        'a',
        "start-mode",
        "0 standard multicast, 1 Ruijie, 2 CERNET",
    ),
    (
        "DhcpMode",
        'd',
        "dhcp-mode",
        "0 disabled, 1 reauthenticate, 2 after, 3 before",
    ),
    (
        "DaemonMode",
        'b',
        "daemon-mode",
        "Unix: 0 foreground, 1 quiet, 2 retain output, 3 log file",
    ),
    (
        "ShowNotify",
        'y',
        "notify",
        "Linux desktop notification duration (0-20 seconds)",
    ),
    (
        "Version",
        'v',
        "client-version",
        "Client version, e.g. 4.10",
    ),
    (
        "DataFile",
        'f',
        "data-file",
        "MPF profile, Windows client executable or directory",
    ),
    (
        "DhcpScript",
        'c',
        "dhcp-script",
        "DHCP executable and arguments, without shell expansion",
    ),
    ("Service", 'S', "service", "0 default, 1 wired 1X"),
    (
        "Verification",
        'A',
        "verification",
        "Verification: auto (default), v2, v3, v4 (shared V3/V4 digest) or legacy (static template)",
    ),
];

pub fn command() -> Command {
    let mut cmd = Command::new(env!("CARGO_PKG_NAME"))
        .author(env!("CARGO_PKG_AUTHORS"))
        .version(env!("CARGO_PKG_VERSION"))
        .about(env!("CARGO_PKG_DESCRIPTION"))
        .arg(
            Arg::new("config")
                .long("config")
                .short('C')
                .value_parser(value_parser!(PathBuf))
                .value_name("FILE")
                .help("INI configuration path"),
        )
        .arg(
            Arg::new("write")
                .long("write")
                .short('w')
                .action(ArgAction::SetTrue)
                .help("Atomically save settings, including the legacy password field"),
        )
        .arg(
            Arg::new("check")
                .long("check")
                .action(ArgAction::SetTrue)
                .help("Validate configuration and profile offline"),
        )
        .arg(
            Arg::new("list")
                .long("list-interfaces")
                .action(ArgAction::SetTrue)
                .help("List Ethernet interfaces and exit"),
        )
        .arg(
            Arg::new("decode")
                .long("decode")
                .short('q')
                .value_parser(value_parser!(PathBuf))
                .value_name("SuConfig.dat")
                .help("Decode a local SuConfig.dat file and exit"),
        )
        .arg(
            Arg::new("stop")
                .long("stop")
                .short('k')
                .num_args(0..=1)
                .default_missing_value("stop")
                .value_parser(["stop", "restart", "1"])
                .help("Stop the active client or restart with the supplied settings"),
        )
        .arg(
            Arg::new("stdin")
                .long("password-stdin")
                .action(ArgAction::SetTrue)
                .help("Read one password line from standard input"),
        )
        .arg(
            Arg::new("passfile")
                .long("password-file")
                .value_parser(value_parser!(PathBuf))
                .value_name("FILE")
                .help("Read a single-line password file"),
        )
        .group(clap::ArgGroup::new("secret").args(["Password", "stdin", "passfile"]))
        .arg(
            Arg::new("resolve")
                .long("resolve")
                .value_name("HOST")
                .conflicts_with_all(["write", "secret"])
                .help("Resolve A and AAAA records. Use -n with custom DNS to select an interface"),
        )
        .group(
            clap::ArgGroup::new("operation").args(["check", "list", "decode", "stop", "resolve"]),
        )
        .arg(
            Arg::new("cli")
                .long("cli")
                .action(ArgAction::SetTrue)
                .help("Run in the terminal, including in a desktop session"),
        )
        .arg(
            Arg::new("usage")
                .short('?')
                .action(ArgAction::Help)
                .hide(true),
        );
    #[cfg(feature = "gui")]
    {
        cmd = cmd.arg(
            Arg::new("gui")
                .long("gui")
                .action(ArgAction::SetTrue)
                .conflicts_with_all(["cli", "operation", "write"])
                .help("Open the desktop client without saving credentials"),
        );
    }
    for &(key, short, long, help) in FIELDS {
        cmd = cmd.arg(Arg::new(key).short(short).long(long).help(help));
    }
    #[cfg(windows)]
    {
        cmd = cmd.arg(
            Arg::new("system-lan")
                .long("system-lan")
                .action(ArgAction::SetTrue)
                .group("operation")
                .requires("Nic")
                .conflicts_with_all(["write", "config", "secret"])
                .conflicts_with_all(FIELDS.iter().map(|f| f.0).filter(|key| *key != "Nic"))
                .help(
                    "Reconnect one wired interface with its Windows 802.1X profile, without Npcap",
                ),
        );
    }
    cmd
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dhcp {
    Off,
    Reauthenticate,
    After,
    Before,
}

#[derive(Clone, Copy)]
pub struct Timing {
    pub timeout: Duration,
    pub echo: Duration,
    pub restart: Duration,
    pub max_fail: u32,
}

#[derive(Clone)]
pub struct Settings {
    pub verification: Verification,
    pub username: String,
    pub password: Zeroizing<Vec<u8>>,
    pub nic: String,
    pub ip: Ipv4Addr,
    pub mask: Option<Ipv4Addr>,
    pub gateway: Ipv4Addr,
    pub dns: crate::dns::Servers,
    pub ping: Option<String>,
    pub timing: Timing,
    pub mode: Mode,
    pub dhcp: Dhcp,
    pub daemon: u8,
    pub notify: u8,
    pub version: Option<[u8; 2]>,
    pub data: Option<PathBuf>,
    pub script: Vec<String>,
    pub wired: bool,
}

fn validate_user(user: &str) -> Result<()> {
    ensure!(
        user.len() <= 64 && !user.chars().any(char::is_control) && user.trim() == user,
        "Username must be at most 64 bytes without control characters or surrounding whitespace"
    );
    Ok(())
}

fn validate_password(secret: &[u8]) -> Result<()> {
    ensure!(
        (1..=64).contains(&secret.len()) && !secret.iter().any(|b| matches!(b, 0 | b'\n' | b'\r')),
        "password must contain 1-64 bytes without NUL, CR or LF"
    );
    Ok(())
}

fn password_line(mut input: impl Read) -> Result<Zeroizing<Vec<u8>>> {
    let mut line = Zeroizing::new(Vec::with_capacity(67));
    input.by_ref().take(67).read_to_end(&mut line)?;
    if line.last() == Some(&b'\n') {
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
    }
    validate_password(&line)?;
    Ok(line)
}

fn decode_password(value: &str) -> Result<Zeroizing<Vec<u8>>> {
    let Some(encoded) = value.strip_prefix(' ') else {
        return Ok(Zeroizing::new(value.as_bytes().to_owned()));
    };
    ensure!(encoded.len() <= 88, "encoded password too long");
    let mut bytes = Zeroizing::new(
        STANDARD
            .decode(encoded)
            .context("invalid legacy password encoding")?,
    );
    for (byte, mask) in bytes.iter_mut().zip(PASSWORD_MASK) {
        *byte ^= mask;
    }
    Ok(bytes)
}

fn encode_password(secret: &[u8]) -> Zeroizing<String> {
    if secret.is_empty() {
        return Zeroizing::new(String::new());
    }
    let masked = Zeroizing::new(
        secret
            .iter()
            .zip(PASSWORD_MASK)
            .map(|(a, b)| a ^ b)
            .collect::<Vec<_>>(),
    );
    let mut output = Zeroizing::new(String::from(" "));
    STANDARD.encode_string(&masked, &mut output);
    output
}

pub struct Document {
    path: PathBuf,
    text: Zeroizing<String>,
    values: BTreeMap<&'static str, Zeroizing<String>>,
}

impl Document {
    pub fn load(args: &ArgMatches) -> Result<Self> {
        let explicit = args.get_one::<PathBuf>("config");
        let path = if let Some(path) = explicit {
            path.clone()
        } else {
            #[cfg(windows)]
            {
                std::env::var_os("APPDATA")
                    .map(PathBuf::from)
                    .context("APPDATA is not set, specify --config")?
                    .join("WixStone.conf")
            }
            #[cfg(unix)]
            {
                PathBuf::from("/etc/WixStone.conf")
            }
        };
        let mut text = Zeroizing::new(String::new());
        match File::open(&path) {
            Ok(file) => {
                let meta = file.metadata()?;
                ensure!(meta.is_file(), "configuration must be a regular file");
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    ensure!(
                        meta.mode() & 0o022 == 0,
                        "{} is group/world writable",
                        path.display()
                    );
                    ensure!(
                        meta.uid() == 0 || meta.uid() == crate::platform::effective_uid(),
                        "untrusted configuration owner for {}",
                        path.display()
                    );
                }
                text.reserve_exact(meta.len().min(CONFIG_LIMIT) as usize);
                file.take(CONFIG_LIMIT + 1)
                    .read_to_string(&mut text)
                    .context("read UTF-8 configuration")?;
                ensure!(
                    text.len() <= CONFIG_LIMIT as usize,
                    "configuration exceeds 64 KiB"
                );
            }
            Err(e)
                if e.kind() == io::ErrorKind::NotFound
                    && (explicit.is_none() || args.get_flag("write")) => {}
            Err(e) => return Err(e).with_context(|| format!("open {}", path.display())),
        }
        let mut doc = Self {
            path,
            text,
            values: BTreeMap::new(),
        };
        doc.parse()
            .with_context(|| format!("invalid configuration in {}", doc.path.display()))?;
        Ok(doc)
    }

    fn parse(&mut self) -> Result<()> {
        let mut active = false;
        let mut seen = false;
        let text = self.text.trim_start_matches('\u{feff}');
        for (i, line) in text.lines().enumerate() {
            let n = i + 1;
            let line = line.trim_start();
            if line.is_empty() || line.starts_with(['#', ';']) {
                continue;
            }
            if line.starts_with('[') {
                ensure!(line.trim_end().ends_with(']'), "line {n}: invalid section");
                active = line.trim_end().eq_ignore_ascii_case(SECTION);
                ensure!(!active || !seen, "line {n}: duplicate {SECTION} section");
                seen |= active;
            } else if active {
                let (name, value) = line
                    .split_once('=')
                    .with_context(|| format!("line {n}: expected key=value"))?;
                let key = lookup(name).with_context(|| format!("line {n}: unknown key"))?;
                let value = if key == "Password" {
                    value
                } else {
                    value.trim()
                };
                ensure!(
                    self.values
                        .insert(key, Zeroizing::new(value.to_owned()))
                        .is_none(),
                    "line {n}: duplicate {key}"
                );
            }
        }
        ensure!(seen || text.trim().is_empty(), "missing {SECTION} section");
        Ok(())
    }

    pub fn settings(&mut self, args: &mut ArgMatches) -> Result<Settings> {
        let password = if args.contains_id("resolve") {
            Zeroizing::default()
        } else {
            self.password(args)?
        };
        for &(key, ..) in FIELDS {
            if let Some(value) = args.remove_one::<String>(key) {
                ensure!(value.trim() == value, "invalid {key}");
                self.values.insert(key, Zeroizing::new(value));
            }
            ensure!(
                !self.value(key).contains(['\r', '\n', '\0']),
                "invalid {key}"
            );
        }
        self.validate(password)
    }

    fn password(&self, args: &mut ArgMatches) -> Result<Zeroizing<Vec<u8>>> {
        let password = if args.get_flag("stdin") {
            let mut line = Zeroizing::new(Vec::with_capacity(67));
            io::stdin().lock().take(67).read_until(b'\n', &mut line)?;
            password_line(line.as_slice())?
        } else if let Some(path) = args.get_one::<PathBuf>("passfile") {
            let file = File::open(path).context("open password file")?;
            ensure!(
                file.metadata()?.is_file(),
                "password file must be a regular file"
            );
            password_line(file)?
        } else if let Some(value) = args.remove_one::<String>("Password") {
            let bytes = Zeroizing::new(value.into_bytes());
            validate_password(&bytes)?;
            bytes
        } else {
            decode_password(self.value("Password"))?
        };
        if !password.is_empty() {
            validate_password(&password)?;
        }
        Ok(password)
    }

    fn validate(&self, password: Zeroizing<Vec<u8>>) -> Result<Settings> {
        let number = |key: &str, default: u32, min, max| -> Result<u32> {
            let raw = self.value(key);
            let n = if raw.is_empty() {
                default
            } else {
                raw.parse().with_context(|| format!("invalid {key}"))?
            };
            ensure!((min..=max).contains(&n), "{key} must be in {min}..={max}");
            Ok(n)
        };
        let ip = |key| -> Result<Ipv4Addr> {
            match self.value(key) {
                "" => Ok(Ipv4Addr::UNSPECIFIED),
                v => v
                    .parse()
                    .with_context(|| format!("invalid IPv4 address in {key}")),
            }
        };
        let version = match self.value("Version") {
            "" | "0.00" | "0.0" => None,
            v => {
                let (major, minor) = v.split_once('.').context("expected Version=major.minor")?;
                let major = major.parse::<u8>().context("invalid Version major")?;
                ensure!(major != 0, "Version major must be positive");
                Some([major, minor.parse().context("invalid Version minor")?])
            }
        };
        let script = parse_script(self.value("DhcpScript"))?;
        let username = self.value("Username").to_owned();
        validate_user(&username)?;
        ensure!(
            !self.value("Nic").chars().any(char::is_control),
            "invalid interface name"
        );
        let mode = match number("StartMode", 0, 0, 2)? {
            0 => Mode::Standard,
            1 => Mode::Ruijie,
            _ => Mode::Cernet,
        };
        let dhcp = match number("DhcpMode", 0, 0, 3)? {
            0 => Dhcp::Off,
            1 => Dhcp::Reauthenticate,
            2 => Dhcp::After,
            _ => Dhcp::Before,
        };
        let wired = number("Service", 0, 0, 1)? == 1;
        let verification = match self.value("Verification").to_ascii_lowercase().as_str() {
            "" | "auto" => Verification::Auto,
            "v2" => Verification::V2,
            "v3" | "v4" => Verification::V3V4,
            "legacy" => Verification::Legacy,
            _ => bail!("Verification must be auto, v2, v3, v4 or legacy"),
        };
        ensure!(
            mode != Mode::Cernet || (!wired && verification == Verification::Auto),
            "CERNET requires Service=0 and Verification=auto"
        );
        let mask = if self.value("Mask").is_empty() {
            None
        } else {
            let mask = ip("Mask")?;
            ensure!(
                mask.to_bits().leading_ones() == mask.to_bits().count_ones(),
                "Mask must be contiguous"
            );
            Some(mask)
        };
        let seconds = |key, default, min| {
            number(key, default, min, 86400).map(|v| Duration::from_secs(v.into()))
        };
        let daemon = number("DaemonMode", 0, 0, 3)? as u8;
        ensure!(cfg!(unix) || daemon == 0, "DaemonMode requires Unix");
        Ok(Settings {
            verification,
            username,
            password,
            mode,
            dhcp,
            version,
            wired,
            script,
            mask,
            nic: self.value("Nic").to_owned(),
            ip: ip("IP")?,
            gateway: ip("Gateway")?,
            dns: crate::dns::Servers::parse(self.value("DNS"), self.value("DNS6"))?,
            ping: match self.value("PingHost") {
                "" | "0.0.0.0" | "::" => None,
                host => Some(crate::dns::hostname(host).context("invalid PingHost")?),
            },
            timing: Timing {
                timeout: seconds("Timeout", 8, 1)?,
                echo: seconds("EchoInterval", 30, 0)?,
                restart: seconds("RestartWait", 15, 1)?,
                max_fail: number("MaxFail", 8, 0, u32::MAX)?,
            },
            daemon,
            notify: number("ShowNotify", 0, 0, 20)? as u8,
            data: match self.value("DataFile") {
                "/etc/WixStone/" if cfg!(unix) => None,
                "" => None,
                v => Some(PathBuf::from(v)),
            },
        })
    }

    fn value(&self, key: &str) -> &str {
        self.values.get(key).map(|s| s.as_str()).unwrap_or_default()
    }

    pub fn save(&mut self, settings: &Settings) -> Result<()> {
        self.values
            .insert("Username", Zeroizing::new(settings.username.clone()));
        self.values
            .insert("Nic", Zeroizing::new(settings.nic.clone()));
        self.values
            .insert("Password", encode_password(&settings.password));
        let text = self.text.trim_start_matches('\u{feff}');
        let mut output = Zeroizing::new(String::with_capacity(text.len()));
        let mut active = false;
        for line in text.lines() {
            if line.trim_start().starts_with('[') {
                if active {
                    self.append_remaining(&mut output);
                }
                active = line.trim().eq_ignore_ascii_case(SECTION);
            }
            if active
                && !line.trim_start().starts_with(['#', ';'])
                && let Some((name, _)) = line.split_once('=')
                && let Some(key) = lookup(name)
            {
                output.push_str(name);
                output.push('=');
                if let Some(v) = self.values.remove(key) {
                    output.push_str(&v);
                }
            } else {
                output.push_str(line);
            }
            output.push('\n');
        }
        if text.trim().is_empty() {
            output.push_str(SECTION);
            output.push('\n');
            active = true;
        }
        if active {
            self.append_remaining(&mut output);
        }
        ensure!(
            output.len() <= CONFIG_LIMIT as usize,
            "configuration exceeds 64 KiB"
        );
        ensure!(!self.path.is_symlink(), "refusing to replace a symlink");
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut temp = tempfile::NamedTempFile::new_in(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            temp.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        temp.write_all(output.as_bytes())?;
        temp.as_file().sync_all()?;
        temp.persist(&self.path).context("replace configuration")?;
        #[cfg(unix)]
        File::open(parent)?.sync_all()?;
        eprintln!("Saved {}", self.path.display());
        Ok(())
    }

    fn append_remaining(&self, output: &mut String) {
        for (k, v) in &self.values {
            output.push_str(k);
            output.push('=');
            output.push_str(v);
            output.push('\n');
        }
    }
}

fn lookup(key: &str) -> Option<&'static str> {
    FIELDS
        .iter()
        .find(|field| field.0.eq_ignore_ascii_case(key.trim()))
        .map(|field| field.0)
}

fn parse_script(value: &str) -> Result<Vec<String>> {
    let script = shlex::split(value).context("invalid quoting in DhcpScript")?;
    if let Some(program) = script.first() {
        #[cfg(unix)]
        ensure!(
            Path::new(program).is_absolute() || matches!(program.as_str(), "dhclient" | "udhcpc"),
            "use an absolute DHCP executable path, dhclient or udhcpc"
        );
        #[cfg(windows)]
        ensure!(
            Path::new(program).is_absolute() && program.to_ascii_lowercase().ends_with(".exe"),
            "DhcpScript requires an absolute .exe path"
        );
    }
    Ok(script)
}

pub fn prompt(label: &str) -> Result<String> {
    ensure!(
        io::stdin().is_terminal(),
        "{label} required in non-interactive mode"
    );
    eprint!("{label}: ");
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().lock().take(1025).read_line(&mut line)?;
    ensure!(line.len() <= 1024, "input too long");
    Ok(line.trim().to_owned())
}

impl Settings {
    pub fn profile(&self) -> Result<Profile> {
        if self.mode == Mode::Cernet {
            return Profile::cernet();
        }
        Profile::load(
            self.data.as_deref(),
            self.version,
            self.wired,
            self.verification,
        )
    }

    #[cfg(feature = "gui")]
    pub fn validate_login(&self) -> Result<()> {
        ensure!(self.daemon == 0, "GUI requires foreground mode");
        ensure!(!self.username.is_empty(), "Username is required");
        validate_user(&self.username)?;
        validate_password(&self.password)
    }

    pub fn credentials(&mut self) -> Result<()> {
        if self.username.is_empty() {
            self.username = prompt("Username")?;
            validate_user(&self.username)?;
            ensure!(!self.username.is_empty(), "Username is required");
        }
        if self.password.is_empty() {
            if !io::stdin().is_terminal() {
                bail!("password required, use --password-file or --password-stdin");
            }
            self.password = Zeroizing::new(rpassword::prompt_password("Password: ")?.into_bytes());
            validate_password(&self.password)?;
        }
        Ok(())
    }
}
