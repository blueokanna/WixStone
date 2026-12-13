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
        Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT, GetConsoleCP, SetConsoleCtrlHandler},
        SystemInformation::GetSystemDirectoryW,
        Threading::{CreateEventW, EVENT_MODIFY_STATE, OpenEventW, SetEvent, WaitForSingleObject},
    },
};
use windows_sys::core::w;

use super::{INTERRUPTED, interrupted};

const EVENT: *const u16 = w!("Local\\WixStone.Stop");

pub(crate) fn system_dir() -> Result<PathBuf> {
    let mut buffer = [0; 32768];
    // SAFETY: buffer holds the specified count of writable UTF-16 units.
    let n = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    ensure!(
        n != 0 && n < buffer.len(),
        "cannot locate the Windows system directory"
    );
    Ok(PathBuf::from(String::from_utf16(&buffer[..n])?))
}

pub(crate) fn npcap_path() -> Result<PathBuf> {
    Ok(system_dir()?.join("Npcap").join("wpcap.dll"))
}

#[cfg(feature = "gui")]
pub(crate) fn attach_console() {
    use windows_sys::Win32::System::Console::{ATTACH_PARENT_PROCESS, AttachConsole};
    // SAFETY: attach only to the parent. STARTF_USESTDHANDLES preserves redirection.
    unsafe { AttachConsole(ATTACH_PARENT_PROCESS) };
}

#[cfg(feature = "gui")]
pub(crate) fn startup_error(message: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
    let text: Vec<_> = message.encode_utf16().chain([0]).collect();
    // SAFETY: both strings remain NUL-terminated and valid until the dialog returns.
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            text.as_ptr(),
            w!("WixStone"),
            MB_OK | MB_ICONERROR,
        )
    };
}

#[cfg(feature = "gui")]
pub(super) fn is_wired(index: u32) -> bool {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetIfEntry2, IF_TYPE_ETHERNET_CSMACD, MIB_IF_ROW2,
    };
    let mut row = MIB_IF_ROW2 {
        InterfaceIndex: index,
        ..Default::default()
    };
    // SAFETY: the index selects the interface and the entire row is writable for the call.
    let result = unsafe { GetIfEntry2(&mut row) };
    const HARDWARE_INTERFACE: u8 = 1;
    result == 0
        && row.Type == IF_TYPE_ETHERNET_CSMACD
        && row.InterfaceAndOperStatusFlags._bitfield & HARDWARE_INTERFACE != 0
}

pub(super) fn device(index: u32) -> Result<String> {
    let mut luid = std::mem::MaybeUninit::uninit();
    let mut guid = std::mem::MaybeUninit::uninit();
    // SAFETY: each output is read only after its initialization succeeded.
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

pub struct Instance {
    handle: OwnedHandle,
    console: bool,
}

impl Instance {
    pub fn acquire(mode: u8) -> Result<Self> {
        ensure!(mode == 0, "DaemonMode requires Unix");
        // SAFETY: the event name and handler have static lifetime. Adopt the returned handle once.
        unsafe {
            let event = CreateEventW(std::ptr::null(), 1, 0, EVENT);
            if event.is_null() {
                return Err(io::Error::last_os_error().into());
            }
            let exists = GetLastError() == ERROR_ALREADY_EXISTS;
            let handle = OwnedHandle::from_raw_handle(event);
            ensure!(!exists, "another client is running");
            let console = GetConsoleCP() != 0;
            if console && SetConsoleCtrlHandler(Some(on_console_event), 1) == 0 {
                return Err(io::Error::last_os_error().into());
            }
            Ok(Self { handle, console })
        }
    }

    pub fn stopping(&self) -> bool {
        // SAFETY: self owns the event handle through this zero-timeout wait.
        interrupted()
            || unsafe { WaitForSingleObject(self.handle.as_raw_handle(), 0) == WAIT_OBJECT_0 }
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        if self.console {
            // SAFETY: acquire registered this exact static callback once per live instance.
            unsafe { SetConsoleCtrlHandler(Some(on_console_event), 0) };
        }
    }
}

pub fn stop() -> Result<()> {
    let start = Instant::now();
    loop {
        // SAFETY: EVENT is NUL-terminated and the owned event stays open through SetEvent.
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
