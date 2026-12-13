//! Read PE image data without loading or executing the client binary.
use anyhow::{Context, Result, ensure};

pub(super) struct Client<'a> {
    pub code: &'a [u8],
    pub version: Option<[u8; 2]>,
}

fn word(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(at..)?.first_chunk().copied()?))
}

fn dword(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..)?.first_chunk().copied()?))
}

pub(super) fn parse(image: &[u8]) -> Result<Client<'_>> {
    ensure!(image.starts_with(b"MZ"), "missing DOS signature");
    let offset = dword(image, 0x3c).context("truncated DOS header")? as usize;
    let pe = image.get(offset..).context("invalid PE offset")?;
    ensure!(pe.starts_with(b"PE\0\0"), "missing PE signature");
    let count = word(pe, 6).context("missing section count")? as usize;
    let optional_size = word(pe, 20).context("missing optional header size")? as usize;
    ensure!(
        optional_size >= 2 && (1..=96).contains(&count),
        "invalid PE header layout"
    );
    let table = 24 + optional_size;
    ensure!(
        matches!(word(pe, 24), Some(0x10b | 0x20b)),
        "unknown PE format"
    );
    let sections = pe
        .get(table..table + 40 * count)
        .context("truncated PE section table")?;
    let mut code = None;
    let mut version = None;
    for header in sections.as_chunks::<40>().0 {
        let offset = dword(header, 20).context("missing raw data offset")? as usize;
        let size = dword(header, 16).context("missing raw data size")? as usize;
        if size == 0 {
            continue;
        }
        let section = image
            .get(offset..)
            .and_then(|s| s.get(..size))
            .context("PE section outside image")?;
        if dword(header, 36).context("missing section flags")? & 0x2000_0020 != 0 && code.is_none()
        {
            ensure!(size >= 8, "PE code section too small");
            code = Some(section);
        }
        if header.starts_with(b".rsrc\0") {
            version = resource_version(section, dword(header, 12).context("missing resource RVA")?);
        }
    }
    Ok(Client {
        code: code.context("missing PE code section")?,
        version,
    })
}

fn resource_version(section: &[u8], rva: u32) -> Option<[u8; 2]> {
    let mut directory = section;
    for level in 0..3 {
        let count = usize::from(word(directory, 12)?) + usize::from(word(directory, 14)?);
        let entry = directory
            .get(16..16 + count * 8)?
            .as_chunks::<8>()
            .0
            .iter()
            .find(|item| level != 0 || dword(*item, 0) == Some(16))?;
        let offset = dword(entry, 4)?;
        if (offset >> 31 != 0) != (level < 2) {
            return None;
        }
        directory = section.get((offset & 0x7fff_ffff) as usize..)?;
    }
    let offset = dword(directory, 0)?.checked_sub(rva)? as usize;
    let info = section
        .get(offset..)?
        .get(..dword(directory, 4)? as usize)?;
    // VS_VERSIONINFO has a 6-byte header, a UTF-16 key and DWORD padding.
    if dword(info, 40)? != 0xfeef04bd {
        return None;
    }
    let major = u8::try_from(word(info, 50)?).ok()?;
    let minor = u8::try_from(word(info, 48)?).ok()?;
    Some([major, minor])
}
