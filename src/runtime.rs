#![forbid(unsafe_code)]

mod helpers;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};

use crate::config::{self, Dhcp, Document, Settings};
use crate::platform::{self, Instance, Interface, Link};
use crate::profile;
use crate::protocol::{Encoder, Mac, Mode, Network};
use crate::session::{Effect, Session};

#[cfg(feature = "gui")]
fn use_desktop(args: &clap::ArgMatches, graphical: bool) -> bool {
    args.get_flag("gui")
        || (graphical
            && !args.ids().any(|id| {
                args.value_source(id.as_str()) == Some(clap::parser::ValueSource::CommandLine)
            }))
}

pub fn run() -> Result<()> {
    let mut args = config::command().get_matches();
    #[cfg(feature = "gui")]
    let desktop = {
        let graphical = cfg!(windows)
            || (cfg!(target_os = "linux")
                && ["WAYLAND_DISPLAY", "DISPLAY"]
                    .iter()
                    .any(|key| std::env::var_os(key).is_some_and(|value| !value.is_empty())));
        let open = use_desktop(&args, graphical);
        ensure!(
            !open || !cfg!(target_os = "linux") || graphical,
            "--gui requires a Wayland or X11 session. Use --cli without a display"
        );
        open
    };
    #[cfg(windows)]
    if args.get_flag("system-lan") {
        let name = args
            .get_one::<String>("Nic")
            .context("--system-lan requires -n")?;
        ensure!(
            !name.trim().is_empty(),
            "--system-lan requires a named interface"
        );
        let interface = choose(name)?;
        system_lan(interface)?;
        println!(
            "Wired reconnect request submitted to Windows. Check the 802.1X result in Windows."
        );
        return Ok(());
    }
    if let Some(path) = args.get_one::<PathBuf>("decode") {
        println!("{}", profile::su_config(path)?);
        return Ok(());
    }
    if args.get_flag("list") {
        list(&platform::interfaces()?);
        return Ok(());
    }
    if args.get_one::<String>("stop").is_some_and(|s| s == "stop") {
        return platform::stop();
    }
    let resolve_on_interface = args.contains_id("resolve") && args.contains_id("Nic");
    let mut doc = Document::load(&args)?;
    let mut settings = doc.settings(&mut args)?;
    if let Some(host) = args.get_one::<String>("resolve") {
        let addresses = if resolve_on_interface
            && (settings.dns.v4.is_some() || settings.dns.v6.is_some())
        {
            ensure!(
                !settings.nic.is_empty(),
                "supply a named interface for DNS diagnostics"
            );
            settings
                .dns
                .resolve_on(host, Some(&choose(&settings.nic)?))?
        } else {
            if resolve_on_interface {
                eprintln!(
                    "The system resolver selects its own route. Use --dns or --dns6 to bind a query to -n."
                );
            }
            settings.dns.resolve(host)?
        };
        for ip in addresses {
            println!("{}\t{ip}", if ip.is_ipv4() { "A" } else { "AAAA" });
        }
        return Ok(());
    }
    #[cfg(feature = "gui")]
    if desktop {
        drop(doc);
        drop(args);
        return crate::gui::open(settings);
    }
    let profile = settings.profile()?;
    if args.get_flag("check") {
        if args.get_flag("write") {
            doc.save(&settings)?;
        }
        println!("Configuration valid (offline)");
        match settings.mode {
            Mode::Cernet => println!("Profile: CERNET"),
            _ => println!("Profile: {}", profile.description()),
        }
        if settings.nic.is_empty() || settings.username.is_empty() || settings.password.is_empty() {
            println!("Interface or credentials pending for live login");
        }
        return Ok(());
    }
    let interface = choose(&settings.nic)?;
    settings.nic.clone_from(&interface.name);
    settings.credentials()?;
    if args.contains_id("stop") {
        platform::stop()?;
    }
    if args.get_flag("write") {
        doc.save(&settings)?;
    }
    drop(doc);
    drop(args);
    connect(settings, interface, profile, &|_, _, line| {
        eprintln!("{line}")
    })
}

#[cfg(windows)]
pub(crate) fn system_lan(interface: Interface) -> Result<()> {
    let ready = || -> Result<()> {
        let mut current = interface.clone();
        current.refresh()?;
        ensure!(
            current.name == interface.name && current.is_wired(),
            "select a physical Ethernet adapter and refresh the list"
        );
        ensure!(
            current.up,
            "connect the Ethernet cable and refresh the list"
        );
        Ok(())
    };
    let command = helpers::wired_command(&interface.name)?;
    ready()?;
    let instance = Instance::acquire(0)?;
    platform::windows::ensure_wired_service()?;
    ready()?;
    ensure!(!instance.stopping(), "Windows wired request cancelled");
    helpers::request_wired(command)
}

pub(crate) fn connect(
    settings: Settings,
    mut interface: Interface,
    profile: profile::Profile,
    report: &dyn Fn(bool, &Interface, &str),
) -> Result<()> {
    let description = if settings.mode == Mode::Cernet {
        "CERNET".to_owned()
    } else {
        profile.description()
    };
    report(false, &interface, &format!("Profile: {description}"));
    let instance = Instance::acquire(settings.daemon)?;
    if instance.stopping() {
        return Ok(());
    }
    interface.refresh()?;
    let wire = Encoder {
        net: network(&settings, &interface),
        mode: settings.mode,
        profile: &profile,
        first_dhcp: settings.dhcp == Dhcp::Reauthenticate,
        username: &settings.username,
        password: &settings.password,
    };
    let session = Session::new(wire, settings.timing, settings.dhcp);
    let mut client = Client {
        report,
        settings: &settings,
        interface,
        instance,
        session,
        start: Instant::now(),
        helpers: helpers::Monitor::default(),
    };
    client.run()
}

fn network(settings: &Settings, interface: &Interface) -> Network {
    let dhcp = settings.dhcp != Dhcp::Off;
    let ip = if dhcp || settings.ip.is_unspecified() || settings.ip.is_broadcast() {
        interface.ip
    } else {
        settings.ip
    };
    Network {
        mac: interface.mac,
        ip,
        mask: settings.mask.filter(|_| !dhcp).unwrap_or(interface.mask),
        gateway: settings.gateway,
        dns: settings.dns.v4.unwrap_or(std::net::Ipv4Addr::UNSPECIFIED),
        ipv6: interface.ipv6,
        dhcp,
    }
}

fn mac_text(mac: Mac) -> String {
    let [a, b, c, d, e, f] = mac;
    format!("{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{f:02x}")
}

fn list(interfaces: &[Interface]) {
    for (i, interface) in interfaces.iter().enumerate() {
        println!(
            "{}\t{}\t{}\t{}\t{}\t{}",
            i + 1,
            interface.name,
            mac_text(interface.mac),
            interface.ip,
            if interface.up { "up" } else { "down" },
            interface.ipv6.summary()
        );
    }
}

fn choose(name: &str) -> Result<Interface> {
    let mut interfaces = platform::interfaces()?;
    ensure!(!interfaces.is_empty(), "no Ethernet interfaces found");
    if !name.is_empty() {
        return interfaces
            .into_iter()
            .find(|i| i.name == name)
            .with_context(|| format!("interface {name} not found, see --list-interfaces"));
    }
    if interfaces.len() == 1 {
        return Ok(interfaces.remove(0));
    }
    list(&interfaces);
    let index: usize = config::prompt("Interface number")?
        .parse()
        .context("invalid interface number")?;
    ensure!(
        (1..=interfaces.len()).contains(&index),
        "interface number out of range"
    );
    Ok(interfaces.remove(index - 1))
}

struct Client<'a> {
    report: &'a dyn Fn(bool, &Interface, &str),
    settings: &'a Settings,
    instance: Instance,
    interface: Interface,
    session: Session<'a>,
    start: Instant,
    helpers: helpers::Monitor,
}

#[derive(Debug)]
struct LinkLost;

impl std::fmt::Display for LinkLost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Ethernet link unavailable")
    }
}

impl Client<'_> {
    fn apply(&mut self, link: &mut Link, effects: Vec<Effect>) -> Result<()> {
        for effect in effects {
            match effect {
                Effect::Send(frame) => link.send(&frame).context(LinkLost)?,
                Effect::Status(text) => (self.report)(self.session.online(), &self.interface, text),
                Effect::Message(text) => {
                    (self.report)(
                        self.session.online(),
                        &self.interface,
                        &format!("Server: {text}"),
                    );
                    self.helpers.notify(self.settings.notify, &text);
                }
                Effect::Renew => {
                    (self.report)(false, &self.interface, "Renewing IPv4 lease");
                    helpers::renew(self.settings, &mut self.interface, &self.instance)?;
                    if self.instance.stopping() {
                        return Ok(());
                    }
                    let next = self.session.renewed(
                        network(self.settings, &self.interface),
                        self.start.elapsed(),
                    );
                    self.apply(link, next)?;
                }
                Effect::Rejected(n) => bail!("authentication failed {n} consecutive times"),
            }
        }
        Ok(())
    }

    fn run(&mut self) -> Result<()> {
        let mut attempts = 0;
        while !self.instance.stopping() {
            let started = Instant::now();
            let error = match self.open_and_run(attempts) {
                Err(error) if error.is::<LinkLost>() => error,
                other => return other,
            };
            #[cfg(unix)]
            self.instance.ready()?;
            self.helpers.reset();
            self.interface.up = false;
            (self.report)(
                false,
                &self.interface,
                &format!("{error:#}. Waiting for {}", self.interface.name),
            );
            if started.elapsed() >= Duration::from_secs(60) {
                attempts = 0;
            }
            self.wait_for_link(&mut attempts)?;
        }
        Ok(())
    }

    fn wait_for_link(&mut self, attempts: &mut u32) -> Result<()> {
        loop {
            let delay = Duration::from_secs(1 << (*attempts).min(3));
            let since = Instant::now();
            while since.elapsed() < delay {
                if self.instance.stopping() {
                    return Ok(());
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            if self.instance.stopping() {
                return Ok(());
            }
            match platform::interfaces() {
                Ok(list) => match self.interface.selected_in(list) {
                    Some(nic) if nic.up => self.interface = nic,
                    _ => {
                        *attempts = 0;
                        continue;
                    }
                },
                Err(error) => {
                    *attempts += 1;
                    if *attempts >= 5 {
                        return Err(error.context("refresh interface during recovery"));
                    }
                    continue;
                }
            }
            *attempts += 1;
            ensure!(
                *attempts <= 5,
                "repeated packet I/O failure on {}",
                self.interface.name
            );
            return Ok(());
        }
    }

    fn open_and_run(&mut self, attempts: u32) -> Result<()> {
        if !self.interface.up {
            return Err(anyhow::anyhow!("link down").context(LinkLost));
        }
        let mut link = match Link::open(&self.interface, !self.settings.gateway.is_unspecified()) {
            Ok(link) => link,
            Err(error) if (1..5).contains(&attempts) => return Err(error.context(LinkLost)),
            Err(error) => {
                return Err(error.context(format!("open interface {}", self.interface.name)));
            }
        };
        if self.settings.dhcp == Dhcp::Before {
            helpers::renew(self.settings, &mut self.interface, &self.instance)?;
            if self.instance.stopping() {
                return Ok(());
            }
        }
        (self.report)(
            false,
            &self.interface,
            &format!(
                "Using {} ({}, {}, {})",
                self.interface.name,
                mac_text(self.interface.mac),
                self.interface.ip,
                self.interface.ipv6.summary()
            ),
        );
        let result = self.run_link(&mut link);
        if !result.as_ref().is_err_and(|error| error.is::<LinkLost>())
            && let Some(frame) = self.session.logoff()
        {
            let logoff = link.send(&frame).context("send EAPOL-Logoff");
            return result.and(logoff);
        }
        result
    }

    fn run_link(&mut self, link: &mut Link) -> Result<()> {
        let mut buffer = [0; 2048];
        let initial = self.session.start_link(
            network(self.settings, &self.interface),
            self.settings.dhcp,
            self.start.elapsed(),
        );
        if self.instance.stopping() {
            return Ok(());
        }
        self.apply(link, initial)?;
        #[cfg(unix)]
        self.instance.ready()?;
        let mut refresh = Instant::now();
        while !self.instance.stopping() {
            if refresh.elapsed() >= Duration::from_secs(5) {
                refresh = Instant::now();
                match platform::interfaces() {
                    Ok(list) => {
                        let current = self
                            .interface
                            .selected_in(list)
                            .filter(|nic| nic.up)
                            .context("selected adapter disconnected or changed")
                            .context(LinkLost)?;
                        if current != self.interface {
                            self.interface = current;
                            self.helpers.reset();
                            self.session
                                .update_network(network(self.settings, &self.interface));
                            (self.report)(
                                self.session.online(),
                                &self.interface,
                                &format!(
                                    "Interface {}: {}, {}",
                                    self.interface.name,
                                    self.interface.ip,
                                    self.interface.ipv6.summary()
                                ),
                            );
                        }
                    }
                    Err(error) => (self.report)(
                        self.session.online(),
                        &self.interface,
                        &format!("Interface enumeration failed: {error:#}"),
                    ),
                }
            }
            let timer = self.session.tick(self.start.elapsed());
            self.apply(link, timer)?;
            self.helpers.poll(
                self.session.online(),
                self.settings,
                &self.interface,
                |frame| link.send(frame),
                &|text| (self.report)(true, &self.interface, text),
            );
            let n = link.receive(&mut buffer).context(LinkLost)?;
            if n == 0 {
                continue;
            }
            let frame = &buffer[..n];
            if frame.get(12..14) == Some(&[8, 6]) {
                self.helpers
                    .observe(frame, self.settings.gateway, &self.interface);
            } else {
                let events = self.session.receive(frame, self.start.elapsed());
                self.apply(link, events)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "gui")]
    #[test]
    fn only_bare_launch_follows_the_desktop_session() -> Result<()> {
        for (flags, graphical, expected) in [
            (vec![], true, true),
            (vec![], false, false),
            (vec!["--cli"], true, false),
            (vec!["--gui", "-C", "client.conf"], true, true),
            (vec!["-C", "client.conf"], true, false),
            (vec!["-neth0"], true, false),
            (vec!["--password-stdin"], true, false),
            (vec!["--resolve", "localhost"], true, false),
        ] {
            let args =
                config::command().try_get_matches_from(std::iter::once("WixStone").chain(flags))?;
            assert_eq!(use_desktop(&args, graphical), expected);
        }
        Ok(())
    }

    #[test]
    fn selected_adapter_survives_reordering_and_rename_but_not_replacement() {
        let wired = Interface {
            name: "eth0".into(),
            index: 4,
            mac: [2; 6],
            ip: [192, 0, 2, 2].into(),
            ipv6: Default::default(),
            mask: [255, 255, 255, 0].into(),
            up: true,
        };
        let wifi = Interface {
            name: "wlan0".into(),
            index: 2,
            mac: [4; 6],
            ..wired.clone()
        };
        let renamed = Interface {
            name: "wired".into(),
            ..wired.clone()
        };
        assert!(
            wired
                .selected_in(vec![wifi.clone(), wired.clone()])
                .as_ref()
                == Some(&wired)
        );
        assert!(
            wired
                .selected_in(vec![renamed.clone(), wifi.clone()])
                .as_ref()
                == Some(&renamed)
        );
        let replacement = Interface {
            mac: [6; 6],
            ..wired.clone()
        };
        let other_index = Interface {
            index: 7,
            ..wired.clone()
        };
        assert!(
            wired
                .selected_in(vec![wifi, replacement, other_index])
                .is_none()
        );
    }

    #[test]
    fn explicit_masks_include_both_ipv4_prefix_extremes() -> Result<()> {
        let file = tempfile::NamedTempFile::new()?;
        let interface = Interface {
            name: "eth0".into(),
            index: 1,
            mac: [2; 6],
            ip: [192, 0, 2, 1].into(),
            ipv6: Default::default(),
            mask: [255, 255, 255, 0].into(),
            up: true,
        };
        for mask in ["0.0.0.0", "255.255.255.255"] {
            let mut args = config::command().try_get_matches_from([
                "WixStone".as_ref(),
                "-C".as_ref(),
                file.path().as_os_str(),
                "-m".as_ref(),
                mask.as_ref(),
            ])?;
            let mut settings = Document::load(&args)?.settings(&mut args)?;
            assert_eq!(network(&settings, &interface).mask.to_string(), mask);
            settings.dhcp = Dhcp::Before;
            assert_eq!(network(&settings, &interface).mask, interface.mask);
        }
        Ok(())
    }
}
