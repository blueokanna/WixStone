#![forbid(unsafe_code)]

mod transport;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use crate::platform::Interface;
use anyhow::{Context, Result, ensure};
use hickory_resolver::Resolver;
use hickory_resolver::config::{NameServerConfig, ResolveHosts, ResolverConfig};
use hickory_resolver::proto::rr::{Name, RecordType};
use tokio::time::{Instant, timeout_at};
use transport::Transport;

#[derive(Clone, Copy, Debug, Default)]
pub struct Servers {
    pub v4: Option<Ipv4Addr>,
    pub v6: Option<Ipv6Addr>,
}

impl Servers {
    pub fn parse(primary: &str, ipv6: &str) -> Result<Self> {
        let mut servers = Self::default();
        if !ipv6.is_empty() {
            let ip: Ipv6Addr = ipv6.parse().context("invalid DNS6 address")?;
            servers.v6 = (!ip.is_unspecified()).then_some(ip);
        }
        if !primary.is_empty() {
            match primary.parse().context("invalid DNS address")? {
                IpAddr::V4(ip) if !ip.is_unspecified() => servers.v4 = Some(ip),
                IpAddr::V6(ip) if !ip.is_unspecified() => {
                    ensure!(servers.v6.is_none(), "specify only one IPv6 resolver");
                    servers.v6 = Some(ip);
                }
                _ => {}
            }
        }
        ensure!(
            !servers
                .v4
                .is_some_and(|ip| ip.is_multicast() || ip.is_broadcast()),
            "DNS requires a unicast address"
        );
        ensure!(
            !servers.v6.is_some_and(|ip| ip.is_multicast()
                || ip.is_unicast_link_local()
                || ip.to_ipv4_mapped().is_some()),
            "DNS6 requires an unscoped IPv6 unicast address"
        );
        Ok(servers)
    }

    pub fn resolve(self, host: &str) -> Result<Vec<IpAddr>> {
        self.resolve_on(host, None)
    }

    pub fn resolve_on(self, host: &str, nic: Option<&Interface>) -> Result<Vec<IpAddr>> {
        let host = hostname(host)?;
        if let Ok(ip) = host.parse() {
            return Ok(vec![ip]);
        }
        lookup(&host, self.configs(nic)?, nic)
    }

    fn configs(self, nic: Option<&Interface>) -> Result<Vec<NameServerConfig>> {
        let mut servers = Vec::new();
        for ip in self
            .v4
            .map(IpAddr::V4)
            .into_iter()
            .chain(self.v6.map(IpAddr::V6))
        {
            let mut server = NameServerConfig::udp_and_tcp(ip);
            if let Some(nic) = nic
                && !ip.is_loopback()
            {
                let Some(source) = nic.source_for(ip) else {
                    continue;
                };
                for connection in &mut server.connections {
                    connection.bind_addr = Some(SocketAddr::new(source, 0));
                }
            }
            servers.push(server);
        }
        ensure!(
            !servers.is_empty() || (self.v4.is_none() && self.v6.is_none()),
            "no configured DNS server has a usable source address on the selected interface"
        );
        Ok(servers)
    }
}

pub fn hostname(input: &str) -> Result<String> {
    if let Ok(ip) = input.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    ensure!(
        input.len() <= 1024 && !input.contains(['\\', '/', ':', '\0']),
        "invalid hostname"
    );
    let name = Name::from_utf8(input)
        .context("invalid DNS name")?
        .to_ascii();
    let bare = name.strip_suffix('.').unwrap_or(&name);
    ensure!(
        bare.len() <= 253
            && !bare.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && bare.split('.').all(|s| {
                !s.is_empty()
                    && s.len() <= 63
                    && !s.starts_with('-')
                    && !s.ends_with('-')
                    && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }),
        "invalid hostname"
    );
    Ok(name)
}

fn lookup(
    host: &str,
    servers: Vec<NameServerConfig>,
    nic: Option<&Interface>,
) -> Result<Vec<IpAddr>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(async {
        let deadline = Instant::now() + Duration::from_secs(8);
        if servers.is_empty() {
            Ok(timeout_at(deadline, tokio::net::lookup_host((host, 0)))
                .await
                .context("system name resolution timed out")?
                .context("system name resolution failed")?
                .map(|address| address.ip())
                .collect())
        } else {
            explicit_lookup(host, servers, deadline, nic).await
        }
    });
    // An OS resolver may still be waiting on a blocking system call.
    runtime.shutdown_background();
    let mut ips = result?;
    let mut seen = std::collections::HashSet::new();
    ips.retain(|ip| seen.insert(*ip));
    ensure!(!ips.is_empty(), "no A or AAAA records");
    Ok(ips)
}

async fn explicit_lookup(
    host: &str,
    servers: Vec<NameServerConfig>,
    deadline: Instant,
    nic: Option<&Interface>,
) -> Result<Vec<IpAddr>> {
    let mut builder = Resolver::builder_with_config(
        ResolverConfig::from_name_servers(servers),
        Transport::new(nic),
    );
    let options = builder.options_mut();
    options.use_hosts_file = ResolveHosts::Never;
    options.timeout = Duration::from_secs(2);
    options.attempts = 2;
    options.try_tcp_on_error = true;
    let resolver = builder.build()?;
    let mut queries = tokio::task::JoinSet::new();
    for kind in [RecordType::A, RecordType::AAAA] {
        let client = resolver.clone();
        let name = host.to_owned();
        queries.spawn(async move { client.lookup(name, kind).await });
    }
    // Keep answers already received if the other query hits the common deadline.
    let mut ips = Vec::new();
    let mut failure = None;
    while !queries.is_empty() {
        match timeout_at(deadline, queries.join_next()).await {
            Ok(Some(Ok(Ok(reply)))) => ips.extend(
                reply
                    .answers()
                    .iter()
                    .filter_map(|record| record.data.ip_addr()),
            ),
            Ok(Some(Ok(Err(error)))) => failure = Some(anyhow::Error::new(error)),
            Ok(Some(Err(error))) => return Err(error.into()),
            Ok(None) => break,
            Err(_) if !ips.is_empty() => break,
            Err(_) => anyhow::bail!("DNS lookup timed out"),
        }
    }
    if ips.is_empty()
        && let Some(error) = failure
    {
        return Err(error.context("DNS lookup failed"));
    }
    ips.sort_by_key(IpAddr::is_ipv6);
    Ok(ips)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, UdpSocket};
    use std::time::Instant;

    #[test]
    fn names_and_server_addresses_are_validated_before_querying() {
        assert_eq!(hostname("例子.中国.").unwrap(), "xn--fsqu00a.xn--fiqs8s.");
        for bad in [
            "",
            ".",
            "a..b",
            "-x",
            "x-",
            "host:80",
            "a b",
            "127.0.0.999",
            "a/b",
            "_srv.example",
        ] {
            assert!(hostname(bad).is_err(), "{bad}");
        }
        assert!(hostname(&"x".repeat(64)).is_err());
        let dns = Servers::parse("192.0.2.53", "2001:db8::53").unwrap();
        assert_eq!(
            dns.resolve("::1").unwrap(),
            [IpAddr::V6(Ipv6Addr::LOCALHOST)]
        );
        assert_eq!(
            dns.resolve("127.0.0.1").unwrap(),
            [IpAddr::V4(Ipv4Addr::LOCALHOST)]
        );
        assert_eq!(
            Servers::parse("::1", "").unwrap().v6,
            Some(Ipv6Addr::LOCALHOST)
        );
        for (a, b) in [
            ("ff02::1", ""),
            ("224.0.0.1", ""),
            ("::1", "::2"),
            ("", "fe80::1"),
            ("", "127.0.0.1"),
            ("", "::ffff:127.0.0.1"),
        ] {
            assert!(Servers::parse(a, b).is_err());
        }
    }

    const NAME: &str = "dual.example.com.";
    const LIMIT: Duration = Duration::from_secs(3);

    fn response(query: &[u8], families: &[u16], truncated: bool) -> Vec<u8> {
        let end = 12 + NAME.len() + 1;
        let kind = u16::from_be_bytes([query[end], query[end + 1]]);
        let count = if !truncated && families.contains(&kind) {
            2
        } else {
            0
        };
        let mut bytes = query[..end + 4].to_vec();
        bytes[2..12].copy_from_slice(&[
            if truncated { 0x83 } else { 0x81 },
            0x80,
            0,
            1,
            0,
            count,
            0,
            0,
            0,
            0,
        ]);
        for _ in 0..count {
            bytes.extend([0xc0, 12]);
            bytes.extend(kind.to_be_bytes());
            bytes.extend([0, 1, 0, 0, 0, 30]);
            match kind {
                1 => bytes.extend([0, 4, 192, 0, 2, 9]),
                28 => {
                    bytes.extend([0, 16]);
                    bytes.extend("2001:db8::9".parse::<Ipv6Addr>().unwrap().octets());
                }
                _ => panic!("unexpected query type {kind}"),
            }
        }
        bytes
    }

    #[test]
    fn explicit_dns_keeps_only_reachable_transports_without_system_fallback() -> Result<()> {
        let mut nic = Interface {
            name: "wired".into(),
            index: 2,
            mac: [2; 6],
            up: true,
            ip: Ipv4Addr::UNSPECIFIED,
            mask: Ipv4Addr::UNSPECIFIED,
            ipv6: Default::default(),
        };
        let dual = Servers::parse("192.0.2.53", "2001:db8::53")?;
        assert!(dual.configs(Some(&nic)).is_err());
        nic.ipv6.insert("2001:db8::2".parse()?);
        let v6 = dual.configs(Some(&nic))?;
        assert_eq!(v6.len(), 1);
        assert!(v6[0].ip.is_ipv6());
        nic.ip = "192.0.2.2".parse()?;
        let servers = dual.configs(Some(&nic))?;
        assert_eq!(servers.len(), 2);
        for server in servers {
            for connection in server.connections {
                assert_eq!(
                    connection.bind_addr.unwrap().ip(),
                    nic.source_for(server.ip).unwrap()
                );
            }
        }
        nic.up = false;
        assert!(dual.configs(Some(&nic)).is_err());
        assert!(
            Servers::parse("127.0.0.1", "")?.configs(Some(&nic))?[0]
                .connections
                .iter()
                .all(|c| c.bind_addr.is_none())
        );
        Ok(())
    }

    fn local_lookup(
        bind: IpAddr,
        families: &'static [u16],
        truncate_a: bool,
        interface: Option<&Interface>,
    ) -> Result<Vec<IpAddr>> {
        let socket = UdpSocket::bind((bind, 0))?;
        let addr = socket.local_addr()?;
        socket.set_read_timeout(Some(LIMIT))?;
        let mut server = NameServerConfig::udp_and_tcp(bind);
        for connection in &mut server.connections {
            connection.port = addr.port();
            connection.bind_addr = interface.map(|_| SocketAddr::new(bind, 0));
        }
        let listener = TcpListener::bind(addr)?;
        listener.set_nonblocking(true)?;
        let udp = std::thread::spawn(move || -> Result<()> {
            let mut buf = [0; 1024];
            for _ in 0..2 {
                let (n, peer) = socket.recv_from(&mut buf)?;
                let tc = truncate_a && buf[12 + NAME.len() + 2] == 1;
                socket.send_to(&response(&buf[..n], families, tc), peer)?;
            }
            Ok(())
        });
        let tcp = std::thread::spawn(move || -> Result<()> {
            if !truncate_a {
                return Ok(());
            }
            let start = Instant::now();
            let mut stream = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            && start.elapsed() < LIMIT =>
                    {
                        std::thread::sleep(Duration::from_millis(5))
                    }
                    Err(e) => return Err(e.into()),
                }
            };
            // Windows inherits the listener's nonblocking mode. Wait for the DNS frame with bounded I/O.
            stream.set_nonblocking(false)?;
            stream.set_read_timeout(Some(LIMIT))?;
            stream.set_write_timeout(Some(LIMIT))?;
            let mut length = [0; 2];
            stream.read_exact(&mut length)?;
            let mut query = vec![0; usize::from(u16::from_be_bytes(length))];
            stream.read_exact(&mut query)?;
            let reply = response(&query, families, false);
            stream.write_all(&(reply.len() as u16).to_be_bytes())?;
            stream.write_all(&reply)?;
            Ok(())
        });
        let result = lookup(NAME, vec![server], interface);
        udp.join().unwrap()?;
        tcp.join().unwrap()?;
        result
    }

    #[test]
    fn deadline_keeps_a_when_the_server_never_answers_aaaa() -> Result<()> {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        socket.set_read_timeout(Some(LIMIT))?;
        let addr = socket.local_addr()?;
        let mut server = NameServerConfig::udp(addr.ip());
        server.connections[0].port = addr.port();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let answers = std::thread::scope(|scope| {
            let responder = scope.spawn(|| -> Result<()> {
                let mut buf = [0; 1024];
                for _ in 0..2 {
                    let (n, peer) = socket.recv_from(&mut buf)?;
                    if buf[12 + NAME.len() + 2] == 1 {
                        socket.send_to(&response(&buf[..n], &[1], false), peer)?;
                    }
                }
                Ok(())
            });
            let result = runtime.block_on(explicit_lookup(
                NAME,
                vec![server],
                tokio::time::Instant::now() + Duration::from_millis(750),
                None,
            ));
            responder.join().unwrap()?;
            result
        })?;
        assert!(!answers.is_empty());
        assert!(answers.iter().all(|ip| *ip == IpAddr::from([192, 0, 2, 9])));
        Ok(())
    }

    #[test]
    fn interface_bound_udp_and_tcp_work_on_both_loopback_families() -> Result<()> {
        let loopback = getifaddrs::getifaddrs()?
            .find(|i| i.index.is_some() && i.flags.contains(getifaddrs::InterfaceFlags::LOOPBACK))
            .context("no loopback interface")?;
        let nic = Interface {
            name: loopback.name,
            index: loopback.index.unwrap(),
            mac: [0; 6],
            up: true,
            ip: Ipv4Addr::LOCALHOST,
            mask: Ipv4Addr::UNSPECIFIED,
            ipv6: Default::default(),
        };
        for bind in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            let result = local_lookup(bind, &[1], true, Some(&nic))?;
            assert_eq!(result, [IpAddr::from([192, 0, 2, 9])]);
        }
        Ok(())
    }

    #[test]
    fn explicit_servers_return_both_families_and_retry_truncated_udp_over_tcp() -> Result<()> {
        let v4: IpAddr = "192.0.2.9".parse()?;
        let v6: IpAddr = "2001:db8::9".parse()?;
        let local = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let mut both = local_lookup(local, &[1, 28], true, None)?;
        both.sort();
        assert_eq!(both, [v4, v6]);
        assert_eq!(local_lookup(local, &[28], false, None)?, [v6]);
        assert_eq!(
            local_lookup(IpAddr::V6(Ipv6Addr::LOCALHOST), &[1], false, None)?,
            [v4]
        );
        Ok(())
    }
}
