use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::Result;
use getifaddrs::{Address, AddressFamily, InterfaceFlags, Interfaces};

use crate::protocol::{Ipv6Addresses, Mac};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::Link;
#[cfg(all(windows, feature = "gui"))]
pub(crate) mod npcap;
#[cfg(not(target_os = "linux"))]
mod pcap;
#[cfg(not(target_os = "linux"))]
pub use pcap::Link;
#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::{Instance, effective_uid, stop};
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{Instance, stop};
#[cfg(all(windows, feature = "gui"))]
pub(crate) use windows::{attach_console, startup_error};
#[cfg(windows)]
pub(crate) use windows::{npcap_path, system_dir};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

fn interrupted() -> bool {
    INTERRUPTED.load(Ordering::Relaxed)
}

#[cfg(feature = "gui")]
pub fn set_interrupted(interrupted: bool) {
    INTERRUPTED.store(interrupted, Ordering::Relaxed);
}

#[derive(Clone, Eq, PartialEq)]
pub struct Interface {
    pub name: String,
    pub index: u32,
    pub mac: Mac,
    pub ip: Ipv4Addr,
    pub ipv6: Ipv6Addresses,
    pub mask: Ipv4Addr,
    pub up: bool,
}

pub fn interfaces() -> Result<Vec<Interface>> {
    let interfaces: Interfaces = getifaddrs::getifaddrs()?.collect();
    let mut result = Vec::new();
    for (index, item) in interfaces {
        if item
            .flags
            .intersects(InterfaceFlags::LOOPBACK | InterfaceFlags::POINTTOPOINT)
        {
            continue;
        }
        let Some(&Address::Mac(mac)) = item.address.get(AddressFamily::Mac) else {
            continue;
        };
        if mac == [0; 6] || mac[0] & 1 != 0 {
            continue;
        }
        let addresses = item.address.get_all(AddressFamily::V4).unwrap_or_default();
        let preferred = addresses.iter().find(|address| matches!(address, Address::V4(v4) if !v4.address.is_link_local() && !v4.address.is_unspecified()));
        let (ip, mask) = match preferred.or_else(|| addresses.first()) {
            Some(Address::V4(v4)) => (v4.address, v4.netmask.unwrap_or(Ipv4Addr::UNSPECIFIED)),
            _ => (Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED),
        };
        let mut ipv6 = Ipv6Addresses::default();
        for address in item.address.get_all(AddressFamily::V6).unwrap_or_default() {
            if let Address::V6(v6) = address {
                ipv6.insert(v6.address);
            }
        }
        #[cfg(windows)]
        let name = item.description;
        #[cfg(unix)]
        let name = item.name;
        if name.is_empty()
            || name.starts_with('-')
            || name.trim() != name
            || name.chars().any(char::is_control)
        {
            continue;
        }
        result.push(Interface {
            name,
            index,
            mac,
            ip,
            ipv6,
            mask,
            up: item.flags.contains(InterfaceFlags::RUNNING),
        });
    }
    Ok(result)
}

impl Interface {
    #[cfg(feature = "gui")]
    pub fn is_wired(&self) -> bool {
        #[cfg(windows)]
        {
            windows::is_wired(self.index)
        }
        #[cfg(target_os = "linux")]
        {
            let device = std::path::Path::new("/sys/class/net").join(&self.name);
            device.join("device").exists()
                && !device.join("wireless").exists()
                && !device.join("phy80211").exists()
        }
        #[cfg(all(unix, not(target_os = "linux")))]
        {
            false
        }
    }

    pub fn refresh(&mut self) -> Result<()> {
        *self = interfaces()?
            .into_iter()
            .find(|i| i.index == self.index && i.mac == self.mac)
            .ok_or_else(|| anyhow::anyhow!("selected interface disappeared or changed"))?;
        Ok(())
    }
}
