#![forbid(unsafe_code)]

mod helpers;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};

use crate::config::{self, Dhcp, Document, Settings};
use crate::platform::{self, Instance, Interface, Link};
use crate::profile::{self, Profile};
use crate::protocol::{Encoder, Mac, Mode, Network};
use crate::session::{Effect, Session};

pub fn run() -> Result<()> {
    let mut args = config::command().get_matches();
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
    let profile = Profile::load(settings.data.as_deref(), settings.version, settings.wired)?;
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
    let mut interface = choose(&settings.nic)?;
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
    let instance = Instance::acquire(settings.daemon)?;
    if settings.dhcp == Dhcp::Before {
        helpers::renew(&settings, &mut interface, &instance)?;
        if instance.stopping() {
            return Ok(());
        }
    }
    let link = Link::open(&interface, !settings.gateway.is_unspecified())
        .with_context(|| format!("open interface {}", settings.nic))?;
    eprintln!(
        "Using {} ({}, {})",
        settings.nic,
        mac_text(interface.mac),
        interface.ip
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
        dns: settings.dns,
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
            "{}\t{}\t{}\t{}\t{}",
            i + 1,
            interface.name,
            mac_text(interface.mac),
            interface.ip,
            if interface.up { "up" } else { "down" }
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
                Effect::Status(text) => eprintln!("{text}"),
                Effect::Message(text) => {
                    eprintln!("Server: {text}");
                    self.helpers.notify(self.settings.notify, &text);
                }
                Effect::Renew => {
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
        while !self.instance.stopping() {
            let timer = self.session.tick(self.start.elapsed());
            self.apply(timer)?;
            if self.helpers.poll(
                self.session.online(),
                self.settings,
                &self.interface,
                &mut self.link,
            )? {
                eprintln!("Connectivity check failed, restarting authentication");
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

    #[test]
    fn explicit_masks_include_both_ipv4_prefix_extremes() -> Result<()> {
        let file = tempfile::NamedTempFile::new()?;
        let interface = Interface {
            name: "eth0".into(),
            index: 1,
            mac: [2; 6],
            ip: [192, 0, 2, 1].into(),
            mask: [255, 255, 255, 0].into(),
            up: true,
        };
        for mask in ["0.0.0.0", "255.255.255.255"] {
            let mut args = config::command().try_get_matches_from([
                "mentorust".as_ref(),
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
