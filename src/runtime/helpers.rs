//! Bound the lifetime of optional system utilities without blocking EAP timers.
use std::net::{IpAddr, Ipv4Addr};
use std::process::{Child, Command, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};

use super::{Instance, Interface, Mac, Settings, mac_text};

struct Job {
    child: Child,
    deadline: Instant,
}

impl Job {
    fn launch(command: &mut Command, seconds: u64) -> Result<Self> {
        #[cfg(unix)]
        command.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
        #[cfg(all(windows, feature = "gui"))]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
        }
        let child = command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .with_context(|| format!("launch {:?}", command.get_program()))?;
        Ok(Self {
            child,
            deadline: Instant::now() + Duration::from_secs(seconds),
        })
    }

    fn poll(&mut self) -> Result<Option<bool>> {
        if let Some(status) = self.child.try_wait()? {
            return Ok(Some(status.success()));
        }
        if Instant::now() >= self.deadline {
            return Ok(Some(false));
        }
        Ok(None)
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn dhcp_command(settings: &Settings, name: &str) -> Result<Command> {
    if let Some((executable, args)) = settings.script.split_first() {
        let mut command = Command::new(executable);
        for arg in args {
            command.arg(arg.replace("{interface}", name));
        }
        if args.is_empty() && executable == "dhclient" {
            command.arg(name);
        }
        if args.is_empty() && executable == "udhcpc" {
            command.args(["-n", "-q", "-i", name]);
        }
        return Ok(command);
    }
    #[cfg(windows)]
    {
        ensure!(
            !name.is_empty() && !name.contains(['*', '?']),
            "ambiguous DHCP interface"
        );
        let mut command = Command::new(crate::platform::system_dir()?.join("ipconfig.exe"));
        command.args(["/renew", name]);
        Ok(command)
    }
    #[cfg(target_os = "macos")]
    {
        let mut command = Command::new("/usr/sbin/ipconfig");
        command.args(["set", name, "DHCP"]);
        Ok(command)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let mut command = Command::new("dhclient");
        command.args(["-1", name]);
        Ok(command)
    }
}

pub(super) fn renew(
    settings: &Settings,
    interface: &mut Interface,
    instance: &Instance,
) -> Result<()> {
    let refresh = |nic: &mut Interface| -> Result<()> {
        *nic = nic
            .selected_in(crate::platform::interfaces()?)
            .filter(|current| current.up)
            .context("selected adapter disconnected during DHCP")
            .context(super::LinkLost)?;
        Ok(())
    };
    refresh(interface)?;
    eprintln!("Requesting an IPv4 lease on {}", interface.name);
    let mut job = Job::launch(&mut dhcp_command(settings, &interface.name)?, 90)?;
    let mut checked = Instant::now();
    while !instance.stopping() {
        if checked.elapsed() >= Duration::from_secs(1) {
            refresh(interface)?;
            checked = Instant::now();
        }
        if let Some(ok) = job.poll()? {
            if !ok {
                refresh(interface)?;
                anyhow::bail!("DHCP failed or exceeded 90 seconds");
            }
            // macOS ipconfig can return before the lease becomes visible.
            let until = Instant::now() + Duration::from_secs(10);
            while !instance.stopping() {
                refresh(interface)?;
                if !interface.ip.is_unspecified() && !interface.ip.is_link_local() {
                    return Ok(());
                }
                ensure!(
                    Instant::now() < until,
                    "DHCP completed without a usable IPv4 address"
                );
                std::thread::sleep(Duration::from_millis(200));
            }
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

#[cfg(windows)]
pub(super) fn wired_command(name: &str) -> Result<Command> {
    anyhow::ensure!(
        !name.is_empty()
            && name.trim() == name
            && !name.contains(['*', '?', '"', '='])
            && !name.chars().any(char::is_control),
        "invalid wired interface name"
    );
    let mut command = Command::new(crate::platform::system_dir()?.join("netsh.exe"));
    command
        .args(["lan", "reconnect"])
        .arg(format!("interface={name}"));
    Ok(command)
}

#[cfg(windows)]
pub(super) fn request_wired(mut command: Command) -> Result<()> {
    let mut job = Job::launch(&mut command, 15).context("start Windows wired reconnect")?;
    loop {
        if let Some(ok) = job.poll()? {
            ensure!(
                ok,
                "Windows wired reconnect failed or timed out. Check the adapter's 802.1X profile and permissions"
            );
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn ping_command(nic: &Interface, target: IpAddr) -> Result<Command> {
    let source = nic
        .source_for(target)
        .context("no usable source address on selected interface")?;
    #[cfg(windows)]
    let mut command = Command::new(crate::platform::system_dir()?.join("ping.exe"));
    #[cfg(windows)]
    command
        .args([
            if source.is_ipv6() { "-6" } else { "-4" },
            "-n",
            "3",
            "-w",
            "1500",
            "-S",
        ])
        .arg(source.to_string());
    #[cfg(target_os = "macos")]
    let mut command = Command::new(if source.is_ipv6() {
        "/sbin/ping6"
    } else {
        "/sbin/ping"
    });
    #[cfg(target_os = "macos")]
    command
        .args([if source.is_ipv6() { "-B" } else { "-b" }, &nic.name, "-S"])
        .arg(source.to_string());
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut command = Command::new("ping");
    #[cfg(all(unix, not(target_os = "macos")))]
    command.args([if source.is_ipv6() { "-6" } else { "-4" }, "-I", &nic.name]);
    #[cfg(unix)]
    command.args(["-n", "-c", "3"]);
    command.arg(target.to_string()).stderr(Stdio::null());
    Ok(command)
}

#[derive(Default)]
enum Probe {
    #[default]
    Idle,
    Resolving(JoinHandle<Result<Vec<IpAddr>>>),
    Pinging(Job, Option<IpAddr>),
}

fn probe_targets(addresses: Vec<IpAddr>, nic: &Interface) -> Result<(IpAddr, Option<IpAddr>)> {
    let mut candidates = addresses
        .into_iter()
        .filter(|ip| nic.source_for(*ip).is_some());
    let first = candidates
        .next()
        .context("no usable address for connectivity check")?;
    let other = candidates.find(|ip| ip.is_ipv4() != first.is_ipv4());
    Ok((first, other))
}

impl Probe {
    fn poll(&mut self, nic: &Interface) -> Result<Option<bool>> {
        match std::mem::take(self) {
            Self::Resolving(task) if task.is_finished() => {
                let addresses = task
                    .join()
                    .map_err(|_| anyhow::anyhow!("DNS worker exited"))??;
                let (first, other) = probe_targets(addresses, nic)?;
                *self = Self::Pinging(Job::launch(&mut ping_command(nic, first)?, 9)?, other);
                Ok(None)
            }
            Self::Pinging(mut job, fallback) => {
                match (job.poll()?, fallback) {
                    (None, _) => *self = Self::Pinging(job, fallback),
                    (Some(false), Some(ip)) => {
                        *self = Self::Pinging(Job::launch(&mut ping_command(nic, ip)?, 9)?, None)
                    }
                    (result, _) => return Ok(result),
                }
                Ok(None)
            }
            pending => {
                *self = pending;
                Ok(None)
            }
        }
    }
}

#[derive(Default)]
pub(super) struct Monitor {
    probe: Probe,
    next: Option<Instant>,
    gateway: Option<Mac>,
    warning: Option<Instant>,
    notification: Option<Job>,
}

impl Monitor {
    pub fn reset(&mut self) {
        self.probe = Probe::Idle;
        self.next = None;
        self.gateway = None;
    }

    pub fn notify(&mut self, seconds: u8, text: &str) {
        if seconds == 0 || self.notification.is_some() {
            return;
        }
        if cfg!(target_os = "linux") {
            let mut command = Command::new("/usr/bin/notify-send");
            let escaped = text
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('>', "&gt;");
            command.args([
                "-t",
                &(u32::from(seconds) * 1000).to_string(),
                "--",
                "WixStone",
                &escaped,
            ]);
            match Job::launch(&mut command, 5) {
                Ok(job) => self.notification = Some(job),
                Err(e) => eprintln!("Notification unavailable: {e:#}"),
            }
        }
    }

    pub fn poll(
        &mut self,
        online: bool,
        settings: &Settings,
        nic: &Interface,
        send: impl FnOnce(&[u8]) -> Result<()>,
        report: &dyn Fn(&str),
    ) {
        if let Some(notification) = &mut self.notification
            && !matches!(notification.poll(), Ok(None))
        {
            self.notification = None;
        }
        if !online {
            self.reset();
            return;
        }
        match self.probe.poll(nic) {
            Ok(Some(false)) => report(&format!(
                "No ping reply on {}. Check routing or ICMP filtering. Keeping the authenticated session.",
                nic.name
            )),
            Err(e) => report(&format!(
                "Connectivity check unavailable, retrying next interval: {e:#}"
            )),
            _ => {}
        }
        let now = Instant::now();
        if self.next.is_none_or(|at| now >= at) {
            if !settings.gateway.is_unspecified()
                && !nic.ip.is_unspecified()
                && let Err(error) = send(&arp_request(nic, settings.gateway))
            {
                report(&format!("Gateway check failed on {}: {error:#}", nic.name));
            }
            if self.next.is_some()
                && matches!(self.probe, Probe::Idle)
                && let Some(host) = settings.ping.clone()
            {
                let dns = settings.dns;
                let nic = nic.clone();
                match std::thread::Builder::new()
                    .name("dns-probe".into())
                    .spawn(move || dns.resolve_on(&host, Some(&nic)))
                {
                    Ok(task) => self.probe = Probe::Resolving(task),
                    Err(e) => report(&format!("Cannot start connectivity check: {e}")),
                }
            }
            self.next = Some(now + Duration::from_secs(60));
        }
    }

    pub fn observe(&mut self, frame: &[u8], gateway: Ipv4Addr, nic: &Interface) {
        if self.next.is_none()
            || gateway.is_unspecified()
            || frame.len() < 42
            || frame[..6] != nic.mac
            || frame[12..22] != [8, 6, 0, 1, 8, 0, 6, 4, 0, 2]
            || frame[6..12] != frame[22..28]
            || frame[28..32] != gateway.octets()
            || frame[32..38] != nic.mac
            || frame[38..42] != nic.ip.octets()
        {
            return;
        }
        let mut mac = [0; 6];
        mac.copy_from_slice(&frame[22..28]);
        if mac == [0; 6] || mac[0] & 1 != 0 || mac == nic.mac {
            return;
        }
        let previous = *self.gateway.get_or_insert(mac);
        if previous != mac
            && self
                .warning
                .is_none_or(|time| time.elapsed() >= Duration::from_secs(30))
        {
            eprintln!(
                "Gateway {gateway} MAC changed from {} to {}",
                mac_text(previous),
                mac_text(mac)
            );
            self.warning = Some(Instant::now());
        }
    }
}

fn arp_request(nic: &Interface, gateway: Ipv4Addr) -> [u8; 42] {
    let mut packet = [0; 42];
    packet[..6].fill(0xff);
    packet[6..12].copy_from_slice(&nic.mac);
    packet[12..22].copy_from_slice(&[8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
    packet[22..28].copy_from_slice(&nic.mac);
    packet[28..32].copy_from_slice(&nic.ip.octets());
    packet[38..42].copy_from_slice(&gateway.octets());
    packet
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn windows_reconnect_always_names_exactly_one_interface() -> Result<()> {
        let command = wired_command("以太网 2")?;
        assert!(std::path::Path::new(command.get_program()).is_absolute());
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            ["lan", "reconnect", "interface=以太网 2"]
        );
        for bad in ["", " ", "*", "Ethernet?", "eth\n0", "eth\"0", "eth=0"] {
            assert!(wired_command(bad).is_err());
        }
        Ok(())
    }

    #[test]
    fn failed_ping_is_diagnostic_and_does_not_interrupt_gateway_monitoring() -> Result<()> {
        use crate::config::{Document, command};
        let file = tempfile::NamedTempFile::new()?;
        let mut args = command().try_get_matches_from([
            "WixStone".as_ref(),
            "-C".as_ref(),
            file.path().as_os_str(),
            "-g192.0.2.1".as_ref(),
        ])?;
        let settings = Document::load(&args)?.settings(&mut args)?;
        let nic = Interface {
            name: "wired".into(),
            index: 3,
            mac: [2; 6],
            up: true,
            ip: [192, 0, 2, 2].into(),
            mask: [255, 255, 255, 0].into(),
            ipv6: Default::default(),
        };
        let mut command = Command::new(std::env::current_exe()?);
        command.arg("--invalid-test-option").stderr(Stdio::null());
        let mut monitor = Monitor {
            probe: Probe::Pinging(Job::launch(&mut command, 0)?, None),
            next: Some(Instant::now()),
            ..Default::default()
        };
        let warnings = std::cell::RefCell::new(Vec::new());
        let mut gateway = Vec::new();
        monitor.poll(
            true,
            &settings,
            &nic,
            |frame| {
                gateway.extend_from_slice(frame);
                Ok(())
            },
            &|text| warnings.borrow_mut().push(text.to_owned()),
        );
        assert_eq!(gateway, arp_request(&nic, settings.gateway));
        assert!(
            warnings
                .into_inner()
                .iter()
                .any(|line| line.contains("No ping reply on wired"))
        );
        assert!(monitor.next.is_some_and(|next| next > Instant::now()));
        Ok(())
    }

    #[test]
    fn probe_uses_only_available_families_and_prefers_a_distinct_fallback() -> Result<()> {
        let mut nic = Interface {
            name: "eth0".into(),
            index: 1,
            mac: [2; 6],
            up: true,
            ip: Ipv4Addr::UNSPECIFIED,
            mask: Ipv4Addr::UNSPECIFIED,
            ipv6: Default::default(),
        };
        let v4: IpAddr = "192.0.2.1".parse()?;
        let v6: IpAddr = "2001:db8::1".parse()?;
        nic.ipv6.insert("fe80::2".parse()?);
        assert!(probe_targets(vec![v4, v6], &nic).is_err());
        nic.ipv6.insert("2001:db8::2".parse()?);
        assert_eq!(probe_targets(vec![v4, v6], &nic)?, (v6, None));
        nic.ip = "192.0.2.2".parse()?;
        assert_eq!(
            probe_targets(vec![v4, "192.0.2.3".parse()?, v6], &nic)?,
            (v4, Some(v6))
        );
        assert_eq!(probe_targets(vec![v6, v4], &nic)?, (v6, Some(v4)));
        for target in [v4, v6] {
            let command = ping_command(&nic, target)?;
            let args: Vec<_> = command
                .get_args()
                .map(|arg| arg.to_str().unwrap())
                .collect();
            #[cfg(any(windows, target_os = "macos"))]
            assert!(
                args.windows(2)
                    .any(|pair| pair == ["-S", &nic.source_for(target).unwrap().to_string()])
            );
            #[cfg(target_os = "macos")]
            assert!(
                args.windows(2)
                    .any(|pair| pair == [if target.is_ipv6() { "-B" } else { "-b" }, "eth0"])
            );
            #[cfg(target_os = "linux")]
            assert!(args.windows(2).any(|pair| pair == ["-I", "eth0"]));
            assert_eq!(*args.last().unwrap(), target.to_string());
        }
        nic.up = false;
        assert!(ping_command(&nic, v6).is_err());
        assert!(probe_targets(vec![v4, v6], &nic).is_err());
        Ok(())
    }
}
