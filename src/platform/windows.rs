use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::{Result, ensure};
use windows_sys::Win32::{
    Foundation::{ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, GetLastError, WAIT_OBJECT_0},
    NetworkManagement::IpHelper::{ConvertInterfaceIndexToLuid, ConvertInterfaceLuidToGuid},
    System::{
        Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, SetConsoleCtrlHandler},
        SystemInformation::GetSystemDirectoryW,
        Threading::{CreateEventW, EVENT_MODIFY_STATE, OpenEventW, SetEvent, WaitForSingleObject},
    },
};
use windows_sys::core::w;

use super::{INTERRUPTED, interrupted};

const EVENT: *const u16 = w!("Local\\Mentorust.Stop");

pub(crate) fn system_dir() -> Result<PathBuf> {
    let mut buffer = [0; 32768];
    // SAFETY: the array provides the requested number of UTF-16 code units.
    let n = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    ensure!(
        n != 0 && n < buffer.len(),
        "cannot locate the Windows system directory"
    );
    Ok(PathBuf::from(String::from_utf16(&buffer[..n])?))
}

pub(super) fn device(index: u32) -> Result<String> {
    let mut luid = std::mem::MaybeUninit::uninit();
    let mut guid = std::mem::MaybeUninit::uninit();
    // SAFETY: outputs are valid and read only after the corresponding API succeeds.
    let id = unsafe {
        ensure!(
            ConvertInterfaceIndexToLuid(index, luid.as_mut_ptr()) == 0,
            "invalid interface index"
        );
        ensure!(
            ConvertInterfaceLuidToGuid(luid.as_ptr(), guid.as_mut_ptr()) == 0,
            "cannot resolve interface GUID"
        );
        guid.assume_init()
    };
    Ok(format!(
        r"\Device\NPF_{{{:08X}-{:04X}-{:04X}-{}-{}}}",
        id.data1,
        id.data2,
        id.data3,
        hex::encode_upper(&id.data4[..2]),
        hex::encode_upper(&id.data4[2..])
    ))
}

unsafe extern "system" fn on_console_event(event: u32) -> i32 {
    if matches!(event, CTRL_C_EVENT | CTRL_BREAK_EVENT) {
        INTERRUPTED.store(true, Ordering::Relaxed);
        return 1;
    }
    0
}

pub struct Instance(OwnedHandle);

impl Instance {
    pub fn acquire(mode: u8) -> Result<Self> {
        ensure!(mode == 0, "DaemonMode requires Unix");
        // SAFETY: the event name is a static UTF-16 string and the console callback
        // has process lifetime. A successful handle is owned exactly once.
        unsafe {
            let event = CreateEventW(std::ptr::null(), 1, 0, EVENT);
            if event.is_null() {
                return Err(io::Error::last_os_error().into());
            }
            let exists = GetLastError() == ERROR_ALREADY_EXISTS;
            let guard = Self(OwnedHandle::from_raw_handle(event));
            ensure!(!exists, "another client is running");
            if SetConsoleCtrlHandler(Some(on_console_event), 1) == 0 {
                return Err(io::Error::last_os_error().into());
            }
            Ok(guard)
        }
    }

    pub fn stopping(&self) -> bool {
        // SAFETY: self owns the event handle through this zero-timeout wait.
        interrupted() || unsafe { WaitForSingleObject(self.0.as_raw_handle(), 0) == WAIT_OBJECT_0 }
    }
}

pub fn stop() -> Result<()> {
    let start = Instant::now();
    loop {
        // SAFETY: the constant name is NUL terminated. Release our handle before
        // retrying so the kernel can delete the event on client shutdown.
        unsafe {
            let event = OpenEventW(EVENT_MODIFY_STATE, 0, EVENT);
            if event.is_null() {
                if GetLastError() == ERROR_FILE_NOT_FOUND {
                    return Ok(());
                }
                return Err(io::Error::last_os_error().into());
            }
            let _handle = OwnedHandle::from_raw_handle(event);
            if SetEvent(event) == 0 {
                return Err(io::Error::last_os_error().into());
            }
        }
        ensure!(
            start.elapsed() < Duration::from_secs(10),
            "shutdown timed out"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}
