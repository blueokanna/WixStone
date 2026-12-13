//! Linux uses a bound AF_PACKET socket. No pcap runtime is needed.
use std::fs::File;
use std::io::{self, Read, Write};
use std::mem::size_of_val;
use std::os::fd::{AsRawFd, FromRawFd};

use anyhow::{Context, Result, ensure};

use super::Interface;
use crate::protocol::{PAE, RUIJIE};

pub struct Link(File);

fn checked(result: libc::c_int) -> io::Result<()> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

impl Link {
    pub fn open(interface: &Interface, arp: bool) -> Result<Self> {
        // Start with protocol zero so no traffic arrives before the filter is in place.
        // SAFETY: socket takes only scalar parameters and returns a new descriptor.
        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
        checked(fd).context("open AF_PACKET socket (requires CAP_NET_RAW)")?;
        // SAFETY: fd is valid and ownership is transferred exactly once.
        let socket = Self(unsafe { File::from_raw_fd(fd) });
        let index = i32::try_from(interface.index)?;
        let mut address = libc::sockaddr_ll {
            sll_family: libc::AF_PACKET as _,
            sll_protocol: (libc::ETH_P_PAE as u16).to_be(),
            sll_ifindex: index,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 0,
            sll_addr: [0; 8],
        };
        if arp {
            address.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
            // Classic BPF: load EtherType, accept EAPOL or ARP only.
            let mut filter = [
                libc::sock_filter {
                    code: 0x28,
                    jt: 0,
                    jf: 0,
                    k: 12,
                },
                libc::sock_filter {
                    code: 0x15,
                    jt: 2,
                    jf: 0,
                    k: 0x888e,
                },
                libc::sock_filter {
                    code: 0x15,
                    jt: 1,
                    jf: 0,
                    k: 0x0806,
                },
                libc::sock_filter {
                    code: 0x06,
                    jt: 0,
                    jf: 0,
                    k: 0,
                },
                libc::sock_filter {
                    code: 0x06,
                    jt: 0,
                    jf: 0,
                    k: 2048,
                },
            ];
            let program = libc::sock_fprog {
                len: filter.len() as _,
                filter: filter.as_mut_ptr(),
            };
            socket.option(libc::SOL_SOCKET, libc::SO_ATTACH_FILTER, &program)?;
        }
        let timeout = libc::timeval {
            tv_sec: 0,
            tv_usec: 100_000,
        };
        socket.option(libc::SOL_SOCKET, libc::SO_RCVTIMEO, &timeout)?;
        socket.option(libc::SOL_SOCKET, libc::SO_SNDTIMEO, &timeout)?;
        // SAFETY: address is initialized, correctly sized and lives throughout bind.
        checked(unsafe { libc::bind(fd, (&raw const address).cast(), size_of_val(&address) as _) })
            .context("bind packet socket to interface")?;
        for group in [PAE, RUIJIE] {
            let mut membership = libc::packet_mreq {
                mr_ifindex: index,
                mr_type: libc::PACKET_MR_MULTICAST as _,
                mr_alen: 6,
                mr_address: [0; 8],
            };
            membership.mr_address[..6].copy_from_slice(&group);
            socket.option(libc::SOL_PACKET, libc::PACKET_ADD_MEMBERSHIP, &membership)?;
        }
        Ok(socket)
    }

    fn option<T>(&self, level: i32, key: i32, value: &T) -> io::Result<()> {
        // SAFETY: all callers pass the corresponding native socket option structure.
        // The kernel copies it synchronously, including the BPF instructions.
        checked(unsafe {
            libc::setsockopt(
                self.0.as_raw_fd(),
                level,
                key,
                std::ptr::from_ref(value).cast(),
                size_of_val(value) as _,
            )
        })
    }

    pub fn receive(&mut self, buffer: &mut [u8]) -> Result<usize> {
        match self.0.read(buffer) {
            Ok(n) => Ok(n),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::Interrupted
                        | io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                ) =>
            {
                Ok(0)
            }
            Err(e) => Err(e).context("receive Ethernet frame"),
        }
    }

    pub fn send(&mut self, frame: &[u8]) -> Result<()> {
        ensure!(
            self.0.write(frame).context("send Ethernet frame")? == frame.len(),
            "short packet write"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires network namespace privileges and iproute2"]
    fn isolated_packet_sockets() -> Result<()> {
        // SAFETY: unshare takes a flag only. Create test interfaces exclusively
        // inside this thread's new network namespace.
        checked(unsafe { libc::unshare(libc::CLONE_NEWNET) }).context("isolate packet test")?;
        let ip = |args: &[&str]| -> Result<()> {
            let status = std::process::Command::new("ip").args(args).status()?;
            ensure!(status.success(), "ip {args:?} failed: {status}");
            Ok(())
        };
        ip(&[
            "link", "add", "mr-test0", "type", "veth", "peer", "name", "mr-test1",
        ])?;
        for nic in ["mr-test0", "mr-test1"] {
            ip(&["link", "set", nic, "up"])?;
        }
        let adapters = crate::platform::interfaces()?;
        let adapter = |name: &str| {
            adapters
                .iter()
                .find(|nic| nic.name == name)
                .context("missing test veth")
        };
        let a = adapter("mr-test0")?;
        let b = adapter("mr-test1")?;
        ip(&["addr", "add", "192.0.2.2/24", "dev", &a.name])?;
        ip(&["route", "add", "default", "dev", &a.name, "metric", "200"])?;
        let mut wired = a.clone();
        wired.refresh()?;
        let target = std::net::SocketAddr::from(([203, 0, 113, 53], 53));
        let source = |selected: Option<&Interface>| -> Result<std::net::IpAddr> {
            let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?;
            if let Some(nic) = selected {
                nic.bind_socket(&socket, false)?;
            }
            socket.connect(&target.into())?;
            Ok(socket.local_addr()?.as_socket().unwrap().ip())
        };
        assert_eq!(source(None)?, wired.ip);
        let mut tx = Link::open(&wired, false)?;
        let mut rx = Link::open(b, false)?;
        ip(&[
            "link", "add", "other0", "type", "veth", "peer", "name", "other1",
        ])?;
        ip(&["link", "set", "other1", "up"])?;
        ip(&["addr", "add", "198.51.100.2/24", "dev", "other0"])?;
        ip(&["link", "set", "other0", "up"])?;
        ip(&["route", "add", "default", "dev", "other0", "metric", "10"])?;
        assert_eq!(source(None)?, std::net::IpAddr::from([198, 51, 100, 2]));
        assert_eq!(source(Some(&wired))?, wired.ip);
        let exchange = |tx: &mut Link, rx: &mut Link| -> Result<()> {
            let mut frame = [0; 60];
            frame[..6].copy_from_slice(&PAE);
            frame[6..12].copy_from_slice(&a.mac);
            frame[12..18].copy_from_slice(&[0x88, 0x8e, 1, 1, 0, 0]);
            tx.send(&frame)?;
            let mut buf = [0; 2048];
            let size = rx.receive(&mut buf)?;
            assert_eq!(&buf[..size], &frame);
            assert_eq!(rx.receive(&mut buf)?, 0);
            Ok(())
        };
        exchange(&mut tx, &mut rx)?;
        drop((tx, rx));
        exchange(&mut Link::open(&wired, true)?, &mut Link::open(b, true)?)?;
        ip(&["link", "set", &wired.name, "down"])?;
        wired.refresh()?;
        assert!(!wired.up);
        ip(&["link", "set", &wired.name, "up"])?;
        wired.refresh()?;
        assert!(wired.up);
        exchange(&mut Link::open(&wired, false)?, &mut Link::open(b, false)?)
    }
}
