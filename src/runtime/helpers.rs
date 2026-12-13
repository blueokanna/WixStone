//! Bound the lifetime of optional system utilities without blocking EAP timers.
use std::net::Ipv4Addr;
use std::process::{Child, Command, Stdio};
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

fn ping(target: Ipv4Addr) -> Result<Job> {
    #[cfg(windows)]
    let mut command = Command::new(crate::platform::system_dir()?.join("ping.exe"));
    #[cfg(windows)]
    command.args(["-n", "3", "-w", "1500"]);
    #[cfg(unix)]
    let mut command = Command::new("ping");
    #[cfg(unix)]
    command.args(["-n", "-c", "3"]);
    command.arg(target.to_string()).stderr(Stdio::null());
    Job::launch(&mut command, 9)
}

#[derive(Default)]
pub(super) struct Monitor {
    probe: Option<Job>,
    next: Option<Instant>,
    gateway: Option<Mac>,
    warning: Option<Instant>,
    notification: Option<Job>,
    ping_disabled: bool,
}

impl Monitor {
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
                "Mentorust",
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
    ) -> Result<bool> {
        if let Some(notification) = &mut self.notification
            && !matches!(notification.poll(), Ok(None))
        {
            self.notification = None;
        }
        if !online {
            self.probe = None;
            self.next = None;
            self.gateway = None;
            return Ok(false);
        }
        if let Some(probe) = &mut self.probe
            && let Some(ok) = probe.poll()?
        {
            self.probe = None;
            if !ok {
                return Ok(true);
            }
        }
        let now = Instant::now();
        if self.next.is_none_or(|at| now >= at) {
            if !settings.gateway.is_unspecified() && !nic.ip.is_unspecified() {
                link.send(&arp_request(nic, settings.gateway))?;
            }
            if self.next.is_some() && !settings.ping.is_unspecified() && !self.ping_disabled {
                match ping(settings.ping) {
                    Ok(job) => self.probe = Some(job),
                    Err(e) => {
                        eprintln!("Connectivity checks disabled: {e:#}");
                        self.ping_disabled = true;
                    }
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
