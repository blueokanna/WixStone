//! Ruijie payloads, optional WixStone profiles and client verification data.
#![forbid(unsafe_code)]

mod pe;
mod rj;

use std::fs::File;
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use md5::{Digest, Md5};

const MAX_PROFILE: usize = 32 * 1024 * 1024;
const VENDOR: [u8; 4] = [0, 0, 0x13, 0x11];
const WIRED: [u8; 10] = [0xd3, 0xd0, 0xcf, 0xdf, 0x31, 0x78, 0xc9, 0xcf, 0xcd, 0xf8];

pub fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let meta = file.metadata()?;
    ensure!(meta.is_file(), "{} is not a regular file", path.display());
    ensure!(
        meta.len() <= limit as u64,
        "{} exceeds {limit} bytes",
        path.display()
    );
    let mut bytes = Vec::with_capacity(meta.len() as usize);
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= limit,
        "{} exceeds {limit} bytes",
        path.display()
    );
    Ok(bytes)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verification {
    Auto,
    V2,
    V3V4,
    Legacy,
}

enum DigestMode {
    Static,
    V2 { offset: usize, code: Vec<u8> },
    V3V4 { offset: usize },
}

pub struct Profile {
    pub verification: Verification,
    start: Template,
    challenge: Template,
    digest: DigestMode,
    captured: bool,
}

impl Profile {
    pub fn cernet() -> Result<Self> {
        let template = || Template::parse(builtin(false), None, false);
        Ok(Self {
            verification: Verification::Auto,
            start: template()?,
            challenge: template()?,
            digest: DigestMode::Static,
            captured: false,
        })
    }

    pub fn load(
        path: Option<&Path>,
        version: Option<[u8; 2]>,
        wired: bool,
        verification: Verification,
    ) -> Result<Self> {
        let use_code = matches!(verification, Verification::Auto | Verification::V2);
        let default_dir = if cfg!(windows) || !use_code {
            None
        } else {
            Some(Path::new("/etc/WixStone"))
        };
        let mut directory = default_dir;
        let mut mpf = None;
        let mut executable = None;
        if let Some(path) = path {
            if path.is_dir() {
                directory = Some(path);
            } else {
                directory = path.parent();
                let bytes = read_bounded(path, MAX_PROFILE)?;
                if bytes.starts_with(b"MZ") {
                    executable = Some(bytes);
                } else {
                    mpf = Some(bytes);
                }
            }
        }
        if let Some(dir) = directory.filter(|_| use_code && executable.is_none()) {
            let exe = dir.join("8021x.exe");
            if exe.try_exists()? {
                executable = Some(read_bounded(&exe, MAX_PROFILE)?);
            }
        }
        let client = executable
            .as_deref()
            .map(pe::parse)
            .transpose()
            .context("invalid client PE")?;
        let version = version.or_else(|| client.as_ref().and_then(|p| p.version));
        let mut code = client.map(|p| p.code);
        let captured = mpf.is_some();
        let (start, challenge) = if let Some(data) = &mpf {
            let capture = Capture::parse(data).context("invalid MPF profile")?;
            code = code.or(capture.code);
            (capture.start.to_vec(), capture.challenge.to_vec())
        } else {
            let bytes = builtin(verification != Verification::Legacy || version.is_some() || wired);
            (bytes.clone(), bytes)
        };
        let mut start = Template::parse(start, version, wired).context("invalid Start template")?;
        let challenge =
            Template::parse(challenge, version, wired).context("invalid MD5 template")?;
        // The first Identity prompt can still select CERNET after the Ruijie profile is ready.
        let digest = match (verification, code, challenge.check) {
            (Verification::Legacy, ..) => DigestMode::Static,
            (Verification::Auto | Verification::V2, Some(code), Some(offset)) => DigestMode::V2 {
                offset,
                code: code.to_vec(),
            },
            (Verification::V2, None, _) => {
                anyhow::bail!("V2 requires an 8021x.exe or MPF code section")
            }
            (Verification::V2, _, None) => anyhow::bail!("missing V2 verification attribute"),
            (Verification::Auto, None, _) if start.v34.is_none() && challenge.v34.is_none() => {
                DigestMode::Static
            }
            (Verification::Auto | Verification::V3V4, ..) => {
                let at = start.v34.context("missing Start V3/V4 attribute (0x4d)")?;
                let offset = challenge
                    .v34
                    .context("missing MD5 V3/V4 attribute (0x4d)")?;
                start.data[at..at + 128].copy_from_slice(rj::digest(&[0; 16]).as_bytes());
                DigestMode::V3V4 { offset }
            }
        };
        Ok(Self {
            verification,
            start,
            challenge,
            digest,
            captured,
        })
    }

    pub fn description(&self) -> String {
        let source = if self.captured {
            "MPF"
        } else if self.start.mac.is_some() {
            "extended"
        } else {
            "xrgsu"
        };
        let version = &self.start.data[36..38];
        let verification = match self.digest {
            DigestMode::V3V4 { .. } => "V3/V4 enabled",
            DigestMode::V2 { .. } => "V2 enabled",
            DigestMode::Static => "static template",
        };
        format!("{source} {}.{:02}, {verification}", version[0], version[1])
    }

    pub fn append_payload(
        &self,
        frame: &mut Vec<u8>,
        mac: [u8; 6],
        ipv6: crate::protocol::Ipv6Addresses,
        first_dhcp: bool,
        seed: Option<&[u8; 16]>,
    ) {
        let tpl = if seed.is_some() {
            &self.challenge
        } else {
            &self.start
        };
        let offset = frame.len();
        frame.extend_from_slice(&tpl.data);
        let bytes = &mut frame[offset..];
        if let Some(i) = tpl.dhcp {
            bytes[i] = u8::from(first_dhcp);
        }
        if let Some(i) = tpl.mac {
            bytes[i..i + 6].copy_from_slice(&mac);
        }
        let addresses = [ipv6.link, ipv6.private_link, ipv6.unicast];
        for (field, address) in tpl.ipv6.iter().zip(addresses) {
            if let Some(i) = *field {
                let value = address.unwrap_or(std::net::Ipv6Addr::UNSPECIFIED);
                bytes[i..i + 16].copy_from_slice(&value.octets());
            }
        }
        match (&self.digest, seed) {
            (DigestMode::V2 { offset, code }, Some(seed)) => {
                bytes[*offset..*offset + 32].copy_from_slice(v2(code, seed).as_bytes());
            }
            (DigestMode::V3V4 { offset }, Some(seed)) => {
                bytes[*offset..*offset + 128].copy_from_slice(rj::digest(seed).as_bytes());
            }
            _ => {}
        }
    }
}

struct Capture<'a> {
    start: &'a [u8],
    challenge: &'a [u8],
    code: Option<&'a [u8]>,
}

impl<'a> Capture<'a> {
    fn parse(data: &'a [u8]) -> Result<Self> {
        ensure!(
            data.starts_with(b"HUST") && data.len() >= 16,
            "missing HUST header"
        );
        let field = |i| {
            u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]])
                ^ u32::from_le_bytes(*b"HUST")
        };
        let size = field(4) as usize;
        let offset = field(8) as usize;
        let (extra, frames) = data[16..]
            .split_at_checked(offset)
            .context("invalid packet offset")?;
        ensure!(
            frames.len() % 2 == 0 && (105..=896).contains(&(frames.len() / 2)),
            "unexpected packet lengths"
        );
        let (start, challenge) = frames.split_at(frames.len() / 2);
        let code = if size == 0 || data[4..8] == [0; 4] {
            None
        } else {
            ensure!(size >= 8, "V2 code section too short");
            Some(extra.get(..size).context("truncated V2 code section")?)
        };
        Ok(Self {
            start,
            challenge,
            code,
        })
    }
}

struct Template {
    data: Vec<u8>,
    dhcp: Option<usize>,
    mac: Option<usize>,
    check: Option<usize>,
    v34: Option<usize>,
    ipv6: [Option<usize>; 3],
}

impl Template {
    fn parse(mut data: Vec<u8>, version: Option<[u8; 2]>, wired: bool) -> Result<Self> {
        ensure!(
            data.len() >= 47 && data.starts_with(&VENDOR),
            "missing client header"
        );
        if let Some(version) = version {
            data[36..38].copy_from_slice(&version);
        }
        let mut result = Self {
            data,
            dhcp: None,
            mac: None,
            check: None,
            v34: None,
            ipv6: [None; 3],
        };
        let mut service = false;
        let mut pos = 47;
        while pos < result.data.len() {
            let rest = &result.data[pos..];
            if rest.iter().all(|&b| b == 0) {
                break;
            }
            // Older clients omit the outer type and length octets.
            let outer = rest[0] == 0x1a;
            let base = pos + if outer { 2 } else { 0 };
            let header = result
                .data
                .get(base..base + 6)
                .context("truncated attribute")?;
            ensure!(header.starts_with(&VENDOR), "invalid vendor ID at {pos}");
            let len = usize::from(header[5]);
            let end = base + 4 + len;
            ensure!(
                len >= 2 && end <= result.data.len(),
                "invalid attribute length at {pos}"
            );
            ensure!(
                !outer || usize::from(rest[1]) == end - pos,
                "inconsistent attribute length at {pos}"
            );
            let tail = |width| -> Result<usize> {
                ensure!(len >= width + 2, "attribute too small at {pos}");
                Ok(end - width)
            };
            match header[4] {
                0x17 => {
                    ensure!(result.check.is_none(), "duplicate V2 attribute");
                    result.check = Some(tail(32)?);
                }
                0x4d => {
                    ensure!(
                        len == 130 && result.v34.is_none(),
                        "invalid or duplicate V3/V4 attribute"
                    );
                    result.v34 = Some(base + 6);
                }
                0x18 => result.dhcp = Some(tail(1)?),
                0x2d => result.mac = Some(tail(6)?),
                0x36 | 0x38 | 0x4e => {
                    let slot = match header[4] {
                        0x36 => 0,
                        0x38 => 1,
                        _ => 2,
                    };
                    ensure!(
                        len == 18 && result.ipv6[slot].is_none(),
                        "invalid or duplicate IPv6 attribute at {pos}"
                    );
                    result.ipv6[slot] = Some(base + 6);
                }
                0x39 if wired => {
                    let value = &mut result.data[base + 6..end];
                    ensure!(value.len() >= WIRED.len(), "service field too small");
                    value.fill(0);
                    value[..WIRED.len()].copy_from_slice(&WIRED);
                    service = true;
                }
                _ => {}
            }
            pos = end;
        }
        ensure!(
            !wired || service,
            "Service=1 requires a wired service attribute (0x39)"
        );
        Ok(result)
    }
}

fn builtin(extended: bool) -> Vec<u8> {
    let mut bytes = vec![0; 47];
    bytes[..4].copy_from_slice(&VENDOR);
    bytes[4..13].copy_from_slice(b"8021x.exe");
    bytes[41..45].copy_from_slice(&VENDOR);
    fn add(out: &mut Vec<u8>, kind: u8, value: &[u8]) {
        let len = value.len() as u8;
        out.extend([0x1a, len + 8, 0, 0, 0x13, 0x11, kind, len + 2]);
        out.extend_from_slice(value);
    }
    if !extended {
        bytes[36..40].copy_from_slice(&[1, 0, 1, 0]);
        bytes[46] = 40;
        add(
            &mut bytes,
            0x17,
            &[
                0x91, 0x66, 0x64, 0x93, 0x67, 0x60, 0x65, 0x62, 0x62, 0x94, 0x61, 0x69, 0x67, 0x63,
                0x91, 0x93, 0x92, 0x68, 0x66, 0x93, 0x91, 0x66, 0x95, 0x65, 0xaa, 0xdc, 0x64, 0x98,
                0x96, 0x6a, 0x9d, 0x66,
            ],
        );
        bytes.extend([0, 0, 0x13, 0x11, 0x18, 6, 2, 0, 0, 0]);
        bytes.resize(105, 0);
        return bytes;
    }
    bytes[36..40].copy_from_slice(&[4, 10, 0, 2]);
    add(&mut bytes, 0x17, b"68DC123B7EB239F23A8C000388498639");
    add(&mut bytes, 0x18, &[0; 4]);
    add(&mut bytes, 0x2d, &[0; 6]);
    add(&mut bytes, 0x2f, &[]);
    add(&mut bytes, 0x35, &[1]);
    add(&mut bytes, 0x36, &[0; 16]);
    add(&mut bytes, 0x38, &[0; 16]);
    add(&mut bytes, 0x4e, &[0; 16]);
    add(
        &mut bytes,
        0x4d,
        b"68dc123b07eb239f23a80dcf25875d05770c721e45645e537ab351bb63155ae1\
                              626167eb09223e2a0a78031161ac09da2dc073693a4f5a29286751f97f4d0468",
    );
    add(&mut bytes, 0x39, &[0; 32]);
    let mut client = [0; 64];
    client[..8].copy_from_slice(b"HUSTMOON");
    add(&mut bytes, 0x54, &client);
    add(&mut bytes, 0x55, &[]);
    add(&mut bytes, 0x62, &[0]);
    let length = (bytes.len() - 47) as u16;
    bytes[45..47].copy_from_slice(&length.to_be_bytes());
    bytes.extend([0; 5]);
    bytes
}

fn v2(code: &[u8], seed: &[u8; 16]) -> String {
    let mut table = Md5::new();
    // V2 uses eight equal blocks and discards any trailing partial block.
    for (pair, block) in seed
        .as_chunks::<2>()
        .0
        .iter()
        .zip(code.chunks_exact(code.len() / 8))
    {
        table.update([pair[0]]);
        table.update(Md5::new().chain_update(seed).chain_update(block).finalize());
        table.update([pair[1]]);
    }
    hex::encode(table.finalize())
}

pub fn su_config(path: &Path) -> Result<String> {
    let input = read_bounded(path, 1024 * 1024)?;
    ensure!(!input.is_empty(), "empty SuConfig.dat");
    let mut bytes = input.into_iter().map(|b| !b);
    let mut dictionary = vec![b' '; 1 << 15];
    let mut output = Vec::new();
    let (mut prev, mut last) = (0, 0);
    'groups: while let Some(flags) = bytes.next() {
        for bit in 0..8 {
            let slot = &mut dictionary[(prev << 7) ^ last];
            if flags & (1 << bit) == 0 {
                let Some(literal) = bytes.next() else {
                    break 'groups;
                };
                *slot = literal;
            }
            if *slot == 0 {
                break 'groups;
            }
            output.push(*slot);
            (prev, last) = (last, usize::from(*slot));
        }
    }
    ensure!(!output.is_empty(), "no configuration text found");
    let (text, errors) = encoding_rs::GBK.decode_without_bom_handling(&output);
    ensure!(!errors, "invalid GBK configuration text");
    Ok(text
        .chars()
        .filter(|c| !c.is_control() || matches!(c, '\n' | '\t'))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mpf(code: &[u8]) -> Vec<u8> {
        let mut data = b"HUST".to_vec();
        let size = code.len() as u32 ^ u32::from_le_bytes(*b"HUST");
        data.extend(size.to_le_bytes());
        data.extend(size.to_le_bytes());
        data.extend([0; 4]);
        data.extend(code);
        data.extend(builtin(true));
        let mut challenge = builtin(true);
        challenge[37] = 11;
        data.extend(challenge);
        data
    }

    #[test]
    fn captured_templates_and_v2_verification_use_separate_sections() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("data.mpf");
        std::fs::write(&file, mpf(&(0..32).collect::<Vec<_>>())).unwrap();
        let profile = Profile::load(Some(&file), None, false, Verification::Auto).unwrap();
        let explicit = Profile::load(Some(&file), None, false, Verification::V2).unwrap();
        assert_eq!(profile.description(), explicit.description());
        let mut start = Vec::new();
        profile.append_payload(&mut start, [2; 6], Default::default(), true, None);
        let seed = std::array::from_fn(|i| i as u8);
        let mut response = Vec::new();
        profile.append_payload(
            &mut response,
            [4; 6],
            Default::default(),
            false,
            Some(&seed),
        );
        assert_eq!((start[37], response[37]), (10, 11));
        assert_eq!((start[98], response[98]), (1, 0));
        assert_eq!(&response[107..113], &[4; 6]);
        assert_eq!(&response[55..87], b"2f4f827b17a640b53118343026aecba8");
    }

    #[test]
    fn malformed_offsets_and_tlvs_are_rejected_without_fallback() {
        let mut data = mpf(&[]);
        for end in 0..16 {
            assert!(Capture::parse(&data[..end]).is_err());
        }
        assert!(Capture::parse(&data[..data.len() - 1]).is_err());
        data[8..12].fill(0xff);
        assert!(Capture::parse(&data).is_err());
        assert!(Template::parse(builtin(false), None, true).is_err());
        for (i, b) in [(48, 0), (54, 1), (54, 255), (106, 2)] {
            let mut template = builtin(true);
            template[i] = b;
            assert!(Template::parse(template, None, false).is_err());
        }
    }

    #[test]
    fn auto_respects_captured_fields_and_preserves_older_templates() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("data.mpf");
        let load = |mode| Profile::load(Some(&file), None, false, mode);
        let mut data = mpf(&[1; 16]);
        let index = data
            .windows(4)
            .rposition(|v| v == [0x13, 0x11, 0x17, 34])
            .unwrap();
        data[index + 2] = 0x70;
        std::fs::write(&file, data).unwrap();
        assert!(load(Verification::V2).is_err());
        assert!(matches!(
            load(Verification::Auto).unwrap().digest,
            DigestMode::V3V4 { .. }
        ));

        let mut data = mpf(&[]);
        data.truncate(16);
        data.extend(builtin(false));
        data.extend(builtin(false));
        std::fs::write(&file, data).unwrap();
        assert!(matches!(
            load(Verification::Auto).unwrap().digest,
            DigestMode::Static
        ));
        assert!(load(Verification::V3V4).is_err());
    }

    #[test]
    fn verification_rejects_missing_or_malformed_attributes() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("invalid.mpf");
        let mut data = mpf(&[]);
        std::fs::write(&file, &data).unwrap();
        assert!(Profile::load(Some(&file), None, false, Verification::V2).is_err());
        let auto = Profile::load(Some(&file), None, false, Verification::Auto).unwrap();
        assert!(auto.description().contains("V3/V4 enabled"));
        let index = data
            .windows(4)
            .position(|v| v == [0x13, 0x11, 0x4d, 130])
            .unwrap()
            + 2;
        data[index] = 0x70;
        std::fs::write(&file, data).unwrap();
        assert!(Profile::load(Some(&file), None, false, Verification::V3V4).is_err());
        assert!(Profile::load(Some(&file), None, false, Verification::Auto).is_err());
        let mut template = builtin(true);
        template[index - 16] = 0x36;
        assert!(Template::parse(template, None, false).is_err());
    }

    #[test]
    fn pe_parser_checks_every_section_before_access() {
        let mut image = vec![0; 1024];
        image[..2].copy_from_slice(b"MZ");
        image[60] = 64;
        image[64..68].copy_from_slice(b"PE\0\0");
        image[70] = 2;
        image[84] = 224;
        image[88..90].copy_from_slice(&0x10bu16.to_le_bytes());
        let text = 64 + 24 + 224;
        image[text + 16] = 32;
        image[text + 20..text + 24].copy_from_slice(&512u32.to_le_bytes());
        image[text + 36] = 0x20;
        let resource = text + 40;
        image[resource..resource + 5].copy_from_slice(b".rsrc");
        image[resource + 12..resource + 16].copy_from_slice(&4096u32.to_le_bytes());
        image[resource + 16..resource + 20].copy_from_slice(&256u32.to_le_bytes());
        image[resource + 20..resource + 24].copy_from_slice(&768u32.to_le_bytes());
        for i in 0..3 {
            let offset = 768 + i * 24;
            image[offset + 14] = 1;
            image[offset + 16] = 16;
            image[offset + 20] = ((i + 1) * 24) as u8;
            if i < 2 {
                image[offset + 23] = 0x80;
            }
        }
        image[840..844].copy_from_slice(&4192u32.to_le_bytes());
        image[844] = 100;
        image[904..908].copy_from_slice(&0xfeef04bdu32.to_le_bytes());
        image[912] = 10;
        image[914] = 4;
        for end in 0..image.len() {
            assert!(pe::parse(&image[..end]).is_err());
        }
        let client = pe::parse(&image).unwrap();
        assert_eq!(client.code.len(), 32);
        assert_eq!(client.version, Some([4, 10]));
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("8021x.exe"), &image).unwrap();
        let auto = Profile::load(Some(dir.path()), None, false, Verification::Auto).unwrap();
        assert!(auto.description().contains("V2 enabled"));
        image[60..64].fill(0xff);
        assert!(pe::parse(&image).is_err());
    }
}
