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
    let mut doc = Document::load(&args)?;
    let mut settings = doc.settings(&mut args)?;
    if let Some(host) = args.get_one::<String>("resolve") {
        for ip in settings.dns.resolve(host)? {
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
    if settings.dhcp == Dhcp::Before {
        helpers::renew(&settings, &mut interface, &instance)?;
        if instance.stopping() {
            return Ok(());
        }
    }
    let link = Link::open(&interface, !settings.gateway.is_unspecified())
        .with_context(|| format!("open interface {}", settings.nic))?;
    report(
        false,
        &interface,
        &format!(
            "Using {} ({}, {}, {})",
            settings.nic,
            mac_text(interface.mac),
            interface.ip,
            interface.ipv6.summary()
        ),
    );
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
        link,
        session,
        start: Instant::now(),
        helpers: helpers::Monitor::default(),
    };
    let result = client.run();
    if let Some(frame) = client.session.logoff() {
        let logoff = client.link.send(&frame).context("send EAPOL-Logoff");
        result.and(logoff)
    } else {
        result
    }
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
    link: Link,
    session: Session<'a>,
    start: Instant,
    helpers: helpers::Monitor,
}

impl Client<'_> {
    fn apply(&mut self, effects: Vec<Effect>) -> Result<()> {
        for effect in effects {
            match effect {
                Effect::Send(frame) => self.link.send(&frame)?,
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
                    self.apply(next)?;
                }
                Effect::Rejected(n) => bail!("authentication failed {n} consecutive times"),
            }
        }
        Ok(())
    }

    fn run(&mut self) -> Result<()> {
        let mut buffer = [0; 2048];
        let initial = self.session.start(Duration::ZERO);
        self.apply(initial)?;
        #[cfg(unix)]
        self.instance.ready()?;
        let mut refresh = Instant::now();
        let mut unavailable = false;
        while !self.instance.stopping() {
            if refresh.elapsed() >= Duration::from_secs(10) {
                refresh = Instant::now();
                let before = self.interface.clone();
                match self.interface.refresh() {
                    Ok(()) if before != self.interface || unavailable => {
                        unavailable = false;
                        self.helpers.reset();
                        self.session
                            .update_network(network(self.settings, &self.interface));
                        (self.report)(
                            self.session.online(),
                            &self.interface,
                            &format!(
                                "Interface {}: {}, {}",
                                if self.interface.up { "up" } else { "down" },
                                self.interface.ip,
                                self.interface.ipv6.summary()
                            ),
                        );
                    }
                    Err(error) if !unavailable => {
                        unavailable = true;
                        self.helpers.reset();
                        (self.report)(
                            false,
                            &self.interface,
                            &format!("Interface refresh failed: {error}"),
                        );
                    }
                    _ => {}
                }
            }
            let timer = self.session.tick(self.start.elapsed());
            self.apply(timer)?;
            if self.helpers.poll(
                self.session.online() && !unavailable && self.interface.up,
                self.settings,
                &self.interface,
                &mut self.link,
                &|text| (self.report)(true, &self.interface, text),
            )? {
                (self.report)(
                    false,
                    &self.interface,
                    "Connectivity check failed, restarting authentication",
                );
                let restart = self.session.start(self.start.elapsed());
                self.apply(restart)?;
            }
            let n = self.link.receive(&mut buffer)?;
            if n == 0 {
                continue;
            }
            let frame = &buffer[..n];
            if frame.get(12..14) == Some(&[8, 6]) {
                self.helpers
                    .observe(frame, self.settings.gateway, &self.interface);
            } else {
                let events = self.session.receive(frame, self.start.elapsed());
                self.apply(events)?;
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
