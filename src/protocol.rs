//! Ethernet, EAPOL and the two vendor dialects. No I/O or timers.
#![forbid(unsafe_code)]

use std::net::{Ipv4Addr, Ipv6Addr};

use md5::{Digest, Md5};

use crate::profile::Profile;

pub type Mac = [u8; 6];
pub const PAE: Mac = [1, 0x80, 0xc2, 0, 0, 3];
pub const RUIJIE: Mac = [1, 0xd0, 0xf8, 0, 0, 3];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    Standard,
    Ruijie,
    Cernet,
}

impl Mode {
    pub fn group(self) -> Mac {
        if self == Self::Ruijie { RUIJIE } else { PAE }
    }
}

#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
pub struct Ipv6Addresses {
    pub link: Option<Ipv6Addr>,
    pub private_link: Option<Ipv6Addr>,
    pub unicast: Option<Ipv6Addr>,
}

impl Ipv6Addresses {
    pub fn insert(&mut self, ip: Ipv6Addr) {
        let bytes = ip.octets();
        let slot = if ip.is_unicast_link_local() {
            if bytes[11..13] == [0xff, 0xfe] {
                &mut self.link
            } else {
                &mut self.private_link
            }
        } else if bytes[0] & 0xe0 == 0x20 || ip.is_unique_local() {
            &mut self.unicast
        } else {
            return;
        };
        // Keep a stable choice across interface enumeration order, preferring
        // global unicast (2000::/3) over unique local (fc00::/7).
        *slot = Some(slot.map_or(ip, |current| current.min(ip)));
    }

    pub fn summary(self) -> String {
        let values: Vec<_> = [self.unicast, self.link, self.private_link]
            .into_iter()
            .flatten()
            .map(|a| a.to_string())
            .collect();
        if values.is_empty() {
            "::".into()
        } else {
            values.join(", ")
        }
    }
}

#[derive(Clone, Copy)]
pub struct Network {
    pub ipv6: Ipv6Addresses,
    pub mac: Mac,
    pub ip: Ipv4Addr,
    pub mask: Ipv4Addr,
    pub gateway: Ipv4Addr,
    pub dns: Ipv4Addr,
    pub dhcp: bool,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Request<'a> {
    Identity(u8, &'a [u8]),
    Challenge(u8, &'a [u8; 16]),
    Notification(u8, &'a [u8]),
    Success(u8, Option<u32>, Messages<'a>),
    Failure(u8, Messages<'a>),
    Heartbeat,
}

#[derive(Debug, Default, Eq, PartialEq)]
pub struct Messages<'a> {
    pub system: &'a [u8],
    pub billing: &'a [u8],
}

pub fn message(bytes: &[u8]) -> String {
    let text = bytes.split(|&b| b == 0).next().unwrap_or_default();
    let decoded = encoding_rs::GBK.decode_without_bom_handling(text).0;
    decoded
        .trim()
        .chars()
        .filter(|c| {
            !c.is_control() && !matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .collect()
}

fn flip(byte: u8) -> u8 {
    !byte.reverse_bits()
}

// Ruijie places these fields beyond the EAP length, relative to the end of
// the system message. A plain EAP-Success has neither a key nor messages.
fn extensions(frame: &[u8]) -> (Option<u32>, Messages<'_>) {
    let Some(&len) = frame.get(27) else {
        return (None, Messages::default());
    };
    let end = 28 + usize::from(len);
    let system = frame.get(28..end).unwrap_or_default();
    let key = frame
        .get(end + 129..)
        .and_then(|s| s.first_chunk::<4>())
        .map(|bytes| u32::from_be_bytes(bytes.map(flip)));
    let billing = frame
        .get(end + 143..)
        .and_then(|s| {
            let (&size, bytes) = s.split_first()?;
            bytes.get(..usize::from(size.checked_sub(2)?))
        })
        .unwrap_or_default();
    (key, Messages { system, billing })
}

pub fn decode(frame: &[u8], local: Mac) -> Option<(Mac, Request<'_>)> {
    let dst = *frame.first_chunk::<6>()?;
    let src = *frame.get(6..)?.first_chunk::<6>()?;
    if (dst != local && dst != PAE && dst != RUIJIE)
        || src == local
        || src[0] & 1 != 0
        || src == [0; 6]
    {
        return None;
    }
    let &[0x88, 0x8e, 1..=3, kind, hi, lo] = frame.get(12..18)? else {
        return None;
    };
    let body = frame.get(18..18 + usize::from(u16::from_be_bytes([hi, lo])))?;
    if kind == 5 && body.is_empty() {
        return Some((src, Request::Heartbeat));
    }
    let &[code, id, hi, lo, ..] = body else {
        return None;
    };
    let len = usize::from(u16::from_be_bytes([hi, lo]));
    if kind != 0 || len < 4 || len > body.len() {
        return None;
    }
    let event = match (code, &body[4..len]) {
        (1, [1, prompt @ ..]) => Request::Identity(id, prompt),
        (1, [2, msg @ ..]) => Request::Notification(id, msg),
        (1, [4, 16, rest @ ..]) => Request::Challenge(id, rest.first_chunk()?),
        (3, []) => {
            let (key, messages) = extensions(frame);
            Request::Success(id, key, messages)
        }
        (4, []) => Request::Failure(id, extensions(frame).1),
        _ => return None,
    };
    Some((src, event))
}

fn header(net: Network) -> [u8; 23] {
    let mut h = [0; 23];
    h[2..5].copy_from_slice(&[0x13, 0x11, u8::from(net.dhcp)]);
    for (field, addr) in
        h[5..21]
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip([net.ip, net.mask, net.gateway, net.dns])
    {
        field.copy_from_slice(&addr.octets());
    }
    let mut crc = 0u16;
    for &byte in &h[..21] {
        crc ^= u16::from(byte) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 == 0 {
                crc << 1
            } else {
                (crc << 1) ^ 0x1021
            };
        }
    }
    h[21..].copy_from_slice(&crc.to_be_bytes());
    h.map(flip)
}

pub struct Encoder<'a> {
    pub net: Network,
    pub profile: &'a Profile,
    pub mode: Mode,
    pub first_dhcp: bool,
    pub username: &'a str,
    pub password: &'a [u8],
}

impl Encoder<'_> {
    fn packet(&self, peer: Mac, kind: u8, len: u16) -> Vec<u8> {
        let capacity = match (self.mode, kind) {
            (Mode::Cernet, _) => 128,
            (_, 0xbf) => 45,
            _ => 1000,
        };
        let mut frame = Vec::with_capacity(capacity);
        frame.extend(if self.mode == Mode::Cernet { PAE } else { peer });
        frame.extend(self.net.mac);
        frame.extend([0x88, 0x8e, 1, kind]);
        frame.extend(len.to_be_bytes());
        frame
    }

    fn append_vendor(&self, frame: &mut Vec<u8>, seed: Option<&[u8; 16]>) {
        frame.extend(header(self.net));
        self.profile
            .append_payload(frame, self.net.mac, self.net.ipv6, self.first_dhcp, seed);
        frame.resize(frame.len().max(1000), 0);
    }

    fn control(&self, peer: Mac, kind: u8) -> Vec<u8> {
        let mut frame = self.packet(peer, kind, 0);
        if self.mode == Mode::Cernet {
            frame.resize(60, 0xa5);
        } else {
            self.append_vendor(&mut frame, None);
        }
        frame
    }

    pub fn start(&self) -> Vec<u8> {
        self.control(self.mode.group(), 1)
    }
    pub fn logoff(&self, peer: Mac) -> Vec<u8> {
        self.control(peer, 2)
    }

    fn response(&self, peer: Mac, id: u8, method: u8, payload_len: usize) -> Vec<u8> {
        let len = (payload_len + 5) as u16;
        let mut frame = self.packet(peer, 0, len);
        frame.extend([2, id]);
        frame.extend(len.to_be_bytes());
        frame.push(method);
        frame
    }

    pub fn identity(&self, peer: Mac, id: u8) -> Vec<u8> {
        let cernet = self.mode == Mode::Cernet;
        let mut frame = self.response(
            peer,
            id,
            1,
            self.username.len() + if cernet { 25 } else { 0 },
        );
        if cernet {
            frame.push(1);
            frame.extend(self.net.ip.octets());
            frame.extend(self.net.mask.octets());
            let mut gateway = self.net.gateway.octets();
            if self.net.gateway.is_unspecified() {
                gateway = self.net.ip.octets();
                gateway[3] = 2;
            }
            frame.extend(gateway);
            frame.extend([0; 4]);
            frame.extend(b"03.02.05");
        }
        frame.extend_from_slice(self.username.as_bytes());
        if !cernet {
            self.append_vendor(&mut frame, None);
        }
        frame
    }

    pub fn challenge(&self, peer: Mac, id: u8, seed: &[u8; 16]) -> Vec<u8> {
        let mut hash = Md5::new().chain_update([id]).chain_update(self.password);
        if self.mode == Mode::Cernet {
            hash.update(b"xxghlmxhzb");
        }
        let mut frame = self.response(peer, id, 4, 17 + self.username.len());
        frame.push(16);
        frame.extend_from_slice(&hash.chain_update(seed).finalize());
        frame.extend_from_slice(self.username.as_bytes());
        if self.mode != Mode::Cernet {
            self.append_vendor(&mut frame, Some(seed));
        }
        frame
    }

    pub fn notification(&self, peer: Mac, id: u8) -> Vec<u8> {
        self.response(peer, id, 2, 0)
    }

    pub fn heartbeat(&self, peer: Mac, key: u32, number: u32) -> Vec<u8> {
        if self.mode == Mode::Cernet {
            return self.control(peer, 6);
        }
        // Ruijie declares a 30-byte body but transmits only 27 bytes.
        let mut frame = self.packet(peer, 0xbf, 30);
        frame.extend([0xff, 0xff, 0x37, 0x77, 0x7f, 0x9f]);
        frame.extend(key.wrapping_add(number).to_be_bytes().map(flip));
        frame.extend([0xff, 0xff, 0x37, 0x77, 0x7f, 0x9f]);
        frame.extend(number.to_be_bytes().map(flip));
        frame.extend([0xff, 0xff, 0x37, 0x77, 0x7f, 0x3f, 0xff]);
        frame
    }
}
