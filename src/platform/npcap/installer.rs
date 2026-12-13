use std::fs::{self, File};
use std::io::{self, Read};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use windows_sys::Win32::{
    Foundation::{ERROR_CANCELLED, WAIT_OBJECT_0},
    Security::WinTrust::*,
    Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ, FILE_SHARE_WRITE},
    System::{
        Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize},
        Threading::{GetExitCodeProcess, INFINITE, WaitForSingleObject},
    },
    UI::{Shell::*, WindowsAndMessaging::SW_SHOWNORMAL},
};
use windows_sys::core::w;

use super::{INSTALLER, SIZE, download};
use crate::platform::system_dir;

const SHA256: &str = "682b57e1c05ef375931975c9d6ded40888f4bfdf9f4b11571e654f962f1199b6";

#[cfg(wixstone_npcap_oem)]
const OEM: Option<(&[u8], &str)> = Some((
    include_bytes!(env!("WIXSTONE_NPCAP_OEM_INSTALLER")),
    env!("WIXSTONE_NPCAP_OEM_SHA256"),
));
#[cfg(not(wixstone_npcap_oem))]
const OEM: Option<(&[u8], &str)> = None;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Source {
    Official,
    Local(PathBuf),
    Oem,
}

impl Source {
    pub(super) fn locate() -> Result<Self> {
        if OEM.is_some() {
            return Ok(Self::Oem);
        }
        let local = std::env::current_exe()?.with_file_name(INSTALLER);
        Ok(if local.try_exists()? {
            Self::Local(local)
        } else {
            Self::Official
        })
    }

    fn prepare(&self) -> Result<Verified> {
        match self {
            Self::Official => Verified::stage(&download::fetch()?, SHA256, false),
            Self::Local(path) => {
                let metadata = fs::symlink_metadata(path)?;
                ensure!(
                    metadata.is_file() && metadata.len() == SIZE as u64,
                    "invalid local {INSTALLER}"
                );
                let bytes = read_bounded(&File::open(path)?, SIZE)?;
                Verified::stage(&bytes, SHA256, true)
            }
            Self::Oem => {
                let (bytes, hash) = OEM.context("missing licensed Npcap OEM package")?;
                ensure!(
                    !hash.eq_ignore_ascii_case(SHA256),
                    "the public installer is not Npcap OEM"
                );
                Verified::stage(bytes, hash, true)
            }
        }
    }

    pub(super) fn install(&self) -> Result<u32> {
        let verified = self.prepare()?;
        let args = (*self == Self::Oem).then_some("/S");
        elevate(&verified.path, args)
    }
}

fn read_bounded(file: &File, length: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(length);
    file.take(length as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() == length, "unexpected Npcap installer length");
    Ok(bytes)
}

struct Verified {
    path: PathBuf,
    _file: File,
    _directory_lock: File,
    _directory: tempfile::TempDir,
}

impl Verified {
    fn stage(bytes: &[u8], hash: &str, offline: bool) -> Result<Self> {
        let directory = tempfile::Builder::new().prefix("WixStone-").tempdir()?;
        // Keep the containing directory from being renamed during elevation.
        let directory_lock = File::options()
            .read(true)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(directory.path())?;
        let path = directory.path().join("npcap-setup.exe");
        {
            use std::io::Write;
            File::create_new(&path)?.write_all(bytes)?;
        }
        // Deny writes and deletion from verification through installer exit.
        let file = File::options()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&path)?;
        let actual = hex::encode(Sha256::digest(read_bounded(&file, bytes.len())?));
        ensure!(actual.eq_ignore_ascii_case(hash), "Npcap SHA-256 mismatch");
        verify_signature(&path, &file, offline)?;
        Ok(Self {
            path,
            _file: file,
            _directory_lock: directory_lock,
            _directory: directory,
        })
    }
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

fn verify_signature(path: &Path, file: &File, offline: bool) -> Result<()> {
    let name = wide(path);
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: name.as_ptr(),
        hFile: file.as_raw_handle(),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut info },
        dwProvFlags: if offline {
            WTD_CACHE_ONLY_URL_RETRIEVAL
        } else {
            WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
        },
        ..Default::default()
    };
    let mut policy = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: the policy, file handle, UTF-16 name and trust records live through this call.
    let status = unsafe { WinVerifyTrust(null_mut(), &mut policy, (&raw mut data).cast()) };
    ensure!(
        status == 0,
        "Npcap Authenticode verification failed (0x{status:08X})"
    );
    Ok(())
}

pub(super) fn start_driver() -> Result<u32> {
    elevate(&system_dir()?.join("sc.exe"), Some("start npcap"))
}

fn elevate(executable: &Path, args: Option<&str>) -> Result<u32> {
    let args = args.map(|text| text.encode_utf16().chain([0]).collect::<Vec<_>>());
    let name = wide(executable);
    let cwd = wide(&system_dir()?);
    let mut request = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOASYNC | SEE_MASK_NOCLOSEPROCESS,
        lpVerb: w!("runas"),
        lpFile: name.as_ptr(),
        lpParameters: args.as_ref().map_or(null(), |text| text.as_ptr()),
        lpDirectory: cwd.as_ptr(),
        nShow: SW_SHOWNORMAL,
        ..Default::default()
    };
    // SAFETY: the setup thread owns this COM initialization. All strings stay valid
    // through synchronous shell execution, and the process handle is adopted once.
    unsafe {
        let hr = CoInitializeEx(null(), COINIT_APARTMENTTHREADED as u32);
        ensure!(hr >= 0, "COM initialization failed (0x{hr:08X})");
        let ok = ShellExecuteExW(&mut request);
        let error = io::Error::last_os_error();
        CoUninitialize();
        if ok == 0 {
            if error.raw_os_error() == Some(ERROR_CANCELLED as i32) {
                return Ok(ERROR_CANCELLED);
            }
            return Err(error.into());
        }
        let handle = request.hProcess;
        ensure!(!handle.is_null(), "missing setup process handle");
        let process = OwnedHandle::from_raw_handle(handle);
        let mut code = 0;
        if WaitForSingleObject(process.as_raw_handle(), INFINITE) != WAIT_OBJECT_0
            || GetExitCodeProcess(process.as_raw_handle(), &mut code) == 0
        {
            return Err(io::Error::last_os_error().into());
        }
        Ok(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_wrong_digest_and_unsigned_files_before_launch() {
        let data = b"MZ unsigned package";
        let error = Verified::stage(data, SHA256, true).err().unwrap();
        assert!(error.to_string().contains("SHA-256"));
        let hash = hex::encode(Sha256::digest(data));
        let error = Verified::stage(data, &hash, true).err().unwrap();
        assert!(error.to_string().contains("Authenticode"));
    }

    #[test]
    #[ignore = "downloads and checks the official installer without launching it"]
    fn verify_public_download_and_offline_copy() -> Result<()> {
        let online = Source::Official.prepare()?;
        let local = Source::Local(online.path.clone()).prepare()?;
        assert!(File::options().write(true).open(&local.path).is_err());
        assert!(fs::remove_file(&local.path).is_err());
        let path = local.path.clone();
        drop(local);
        assert!(!path.exists());
        Ok(())
    }
}
