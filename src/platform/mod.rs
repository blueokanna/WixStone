use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::Result;
use getifaddrs::{Address, AddressFamily, InterfaceFlags, Interfaces};

use crate::protocol::{Ipv6Addresses, Mac};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::Link;
#[cfg(all(target_os = "macos", feature = "gui"))]
mod macos;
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
pub(crate) mod windows;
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
        let up = item.flags.contains(InterfaceFlags::RUNNING);
        // An unauthorized Ethernet port can have carrier before the OS marks it running.
        #[cfg(target_os = "linux")]
        let up = up
            || (item.flags.contains(InterfaceFlags::UP)
                && std::fs::read_to_string(
                    std::path::Path::new("/sys/class/net")
                        .join(&name)
                        .join("operstate"),
                )
                .is_ok_and(|state| state.trim() == "dormant"));
        #[cfg(windows)]
        let up = up || windows::ethernet(index) == Some(true);
        result.push(Interface {
            name,
            index,
            mac,
            ip,
            ipv6,
            mask,
            up,
        });
    }
    Ok(result)
}

#[cfg(feature = "gui")]
pub fn route_source(target: IpAddr) -> std::io::Result<IpAddr> {
    // UDP connect asks the OS to select a route without transmitting a datagram.
    let local: IpAddr = if target.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        std::net::Ipv6Addr::UNSPECIFIED.into()
    };
    let socket = std::net::UdpSocket::bind((local, 0))?;
    socket.connect((target, 443))?;
    Ok(socket.local_addr()?.ip())
}

#[cfg(feature = "gui")]
pub fn preferred_adapter(interfaces: &[Interface]) -> Option<&Interface> {
    #[cfg(target_os = "macos")]
    let names = macos::ethernet_names();
    interfaces.iter().min_by_key(|nic| {
        #[cfg(target_os = "macos")]
        let wired = names.contains(&nic.name);
        #[cfg(not(target_os = "macos"))]
        let wired = nic.is_wired();
        (!wired, !nic.up)
    })
}

impl Interface {
    pub fn source_for(&self, target: IpAddr) -> Option<IpAddr> {
        if !self.up || target.is_unspecified() || target.is_multicast() || target.is_loopback() {
            return None;
        }
        match target {
            IpAddr::V4(ip)
                if !ip.is_broadcast()
                    && !self.ip.is_unspecified()
                    && (!self.ip.is_link_local() || ip.is_link_local()) =>
            {
                Some(self.ip.into())
            }
            IpAddr::V6(ip) if !ip.is_unicast_link_local() && ip.to_ipv4_mapped().is_none() => {
                self.ipv6.unicast.map(IpAddr::V6)
            }
            _ => None,
        }
    }

    pub fn bind_socket(&self, socket: &socket2::Socket, ipv6: bool) -> std::io::Result<()> {
        #[cfg(windows)]
        return windows::bind_socket(socket, self.index, ipv6);
        #[cfg(target_os = "linux")]
        {
            let _ = ipv6;
            socket.bind_device(Some(self.name.as_bytes()))
        }
        #[cfg(target_os = "macos")]
        {
            let index =
                std::num::NonZeroU32::new(self.index).ok_or(std::io::ErrorKind::InvalidInput)?;
            if ipv6 {
                socket.bind_device_by_index_v6(Some(index))
            } else {
                socket.bind_device_by_index_v4(Some(index))
            }
        }
        #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
        {
            let _ = (socket, ipv6);
            Err(std::io::ErrorKind::Unsupported.into())
        }
    }

    #[cfg(any(windows, all(feature = "gui", not(target_os = "macos"))))]
    pub fn is_wired(&self) -> bool {
        #[cfg(windows)]
        {
            windows::ethernet(self.index).is_some()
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

    pub fn selected_in(&self, list: Vec<Self>) -> Option<Self> {
        list.into_iter()
            .find(|i| i.index == self.index && i.mac == self.mac)
    }

    pub fn refresh(&mut self) -> Result<()> {
        *self = self
            .selected_in(interfaces()?)
            .ok_or_else(|| anyhow::anyhow!("selected interface disappeared or changed"))?;
        Ok(())
    }
}
