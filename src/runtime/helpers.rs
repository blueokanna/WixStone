//! Bound the lifetime of optional system utilities without blocking EAP timers.
use std::net::{IpAddr, Ipv4Addr};
use std::process::{Child, Command, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};

use super::{Instance, Interface, Link, Mac, Settings, mac_text};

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

fn dhcp_command(settings: &Settings) -> Result<Command> {
    if let Some((executable, args)) = settings.script.split_first() {
        let mut command = Command::new(executable);
        for arg in args {
            command.arg(arg.replace("{interface}", &settings.nic));
        }
        if args.is_empty() && executable == "dhclient" {
            command.arg(&settings.nic);
        }
        if args.is_empty() && executable == "udhcpc" {
            command.args(["-n", "-q", "-i", &settings.nic]);
        }
        return Ok(command);
    }
    #[cfg(windows)]
    {
        let mut command = Command::new(crate::platform::system_dir()?.join("ipconfig.exe"));
        command.args(["/renew", &settings.nic]);
        Ok(command)
    }
    #[cfg(target_os = "macos")]
    {
        let mut command = Command::new("/usr/sbin/ipconfig");
        command.args(["set", &settings.nic, "DHCP"]);
        Ok(command)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let mut command = Command::new("dhclient");
        command.args(["-1", &settings.nic]);
        Ok(command)
    }
}

pub(super) fn renew(
    settings: &Settings,
    interface: &mut Interface,
    instance: &Instance,
) -> Result<()> {
    eprintln!("Requesting an IPv4 lease on {}", interface.name);
    let mut job = Job::launch(&mut dhcp_command(settings)?, 90)?;
    while !instance.stopping() {
        if let Some(ok) = job.poll()? {
            ensure!(ok, "DHCP failed or exceeded 90 seconds");
            // macOS ipconfig can return before the lease becomes visible.
            let until = Instant::now() + Duration::from_secs(10);
            while !instance.stopping() {
                interface.refresh()?;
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

fn ping(target: IpAddr) -> Result<Job> {
    #[cfg(windows)]
    let mut command = Command::new(crate::platform::system_dir()?.join("ping.exe"));
    #[cfg(windows)]
    command.args(["-n", "3", "-w", "1500"]);
    #[cfg(target_os = "macos")]
    let mut command = Command::new(if target.is_ipv6() {
        "/sbin/ping6"
    } else {
        "/sbin/ping"
    });
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut command = Command::new("ping");
    #[cfg(unix)]
    command.args(["-n", "-c", "3"]);
    command.arg(target.to_string()).stderr(Stdio::null());
    Job::launch(&mut command, 9)
}

#[derive(Default)]
enum Probe {
    #[default]
    Idle,
    Resolving(JoinHandle<Result<Vec<IpAddr>>>),
    Pinging(Job, Option<IpAddr>),
}

fn probe_targets(addresses: Vec<IpAddr>, nic: &Interface) -> Result<(IpAddr, Option<IpAddr>)> {
    let mut candidates = addresses.into_iter().filter(|ip| match ip {
        IpAddr::V4(ip) => {
            !nic.ip.is_unspecified()
                && (!nic.ip.is_link_local() || ip.is_link_local())
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && !ip.is_broadcast()
        }
        IpAddr::V6(ip) => {
            nic.ipv6.unicast.is_some()
                && !ip.is_unicast_link_local()
                && !ip.is_unspecified()
                && !ip.is_multicast()
                && ip.to_ipv4_mapped().is_none()
        }
    });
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
                *self = Self::Pinging(ping(first)?, other);
                Ok(None)
            }
            Self::Pinging(mut job, fallback) => {
                match (job.poll()?, fallback) {
                    (None, _) => *self = Self::Pinging(job, fallback),
                    (Some(false), Some(ip)) => *self = Self::Pinging(ping(ip)?, None),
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
        link: &mut Link,
        report: &dyn Fn(&str),
    ) -> Result<bool> {
        if let Some(notification) = &mut self.notification
            && !matches!(notification.poll(), Ok(None))
        {
            self.notification = None;
        }
        if !online {
            self.reset();
            return Ok(false);
        }
        match self.probe.poll(nic) {
            Ok(Some(false)) => return Ok(true),
            Err(e) => report(&format!(
                "Connectivity check unavailable, retrying next interval: {e:#}"
            )),
            _ => {}
        }
        let now = Instant::now();
        if self.next.is_none_or(|at| now >= at) {
            if !settings.gateway.is_unspecified() && !nic.ip.is_unspecified() {
                link.send(&arp_request(nic, settings.gateway))?;
            }
            if self.next.is_some()
                && matches!(self.probe, Probe::Idle)
                && let Some(host) = settings.ping.clone()
            {
                let dns = settings.dns;
                match std::thread::Builder::new()
                    .name("dns-probe".into())
                    .spawn(move || dns.resolve(&host))
                {
                    Ok(task) => self.probe = Probe::Resolving(task),
                    Err(e) => report(&format!("Cannot start connectivity check: {e}")),
                }
            }
            self.next = Some(now + Duration::from_secs(60));
        }
        Ok(false)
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
        Ok(())
    }
}
