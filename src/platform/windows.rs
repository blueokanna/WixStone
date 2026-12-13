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

pub(crate) fn service_status(name: &str) -> io::Result<Option<u32>> {
    use windows_sys::Win32::{Foundation::ERROR_SERVICE_DOES_NOT_EXIST, System::Services::*};
    struct Service(SC_HANDLE);
    impl Drop for Service {
        fn drop(&mut self) {
            // SAFETY: the wrapper owns one successfully opened service handle.
            unsafe { CloseServiceHandle(self.0) };
        }
    }
    let name: Vec<_> = name.encode_utf16().chain([0]).collect();
    // SAFETY: the service name and query output remain valid while both handles are live.
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err(io::Error::last_os_error());
        }
        let manager = Service(scm);
        let service = OpenServiceW(manager.0, name.as_ptr(), SERVICE_QUERY_STATUS);
        if service.is_null() {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
                Ok(None)
            } else {
                Err(error)
            };
        }
        let service = Service(service);
        let mut status = SERVICE_STATUS::default();
        if QueryServiceStatus(service.0, &mut status) == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Some(status.dwCurrentState))
    }
}

pub(crate) fn ensure_wired_service() -> Result<()> {
    use windows_sys::Win32::System::Services::{
        SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STOPPED,
    };
    if service_status("dot3svc")? == Some(SERVICE_STOPPED) {
        #[cfg(feature = "gui")]
        {
            let code = elevate(&system_dir()?.join("sc.exe"), Some("start dot3svc"))?;
            ensure!(
                code == 0 || code == windows_sys::Win32::Foundation::ERROR_SERVICE_ALREADY_RUNNING,
                "Windows Wired AutoConfig (dot3svc) did not start (code {code})"
            );
        }
        #[cfg(not(feature = "gui"))]
        anyhow::bail!("start Windows Wired AutoConfig (dot3svc) before using --system-lan");
    }
    let start = Instant::now();
    loop {
        match service_status("dot3svc")? {
            Some(SERVICE_RUNNING) => return Ok(()),
            Some(SERVICE_START_PENDING) if start.elapsed() < Duration::from_secs(10) => {
                std::thread::sleep(Duration::from_millis(150));
            }
            _ => anyhow::bail!("Windows Wired AutoConfig (dot3svc) is unavailable"),
        }
    }
}

#[cfg(feature = "gui")]
pub(super) fn elevate(executable: &std::path::Path, args: Option<&str>) -> Result<u32> {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null;
    use windows_sys::Win32::{
        Foundation::ERROR_CANCELLED,
        System::{
            Com::{COINIT_APARTMENTTHREADED, CoInitializeEx, CoUninitialize},
            Threading::{GetExitCodeProcess, INFINITE},
        },
        UI::{Shell::*, WindowsAndMessaging::SW_SHOWNORMAL},
    };
    let args = args.map(|text| text.encode_utf16().chain([0]).collect::<Vec<_>>());
    let name: Vec<_> = executable.as_os_str().encode_wide().chain([0]).collect();
    let cwd: Vec<_> = system_dir()?.as_os_str().encode_wide().chain([0]).collect();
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
    // SAFETY: the calling thread owns this COM initialization. All strings stay valid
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

pub(super) fn ethernet(index: u32) -> Option<bool> {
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
    (result == 0
        && row.Type == IF_TYPE_ETHERNET_CSMACD
        && row.InterfaceAndOperStatusFlags._bitfield & HARDWARE_INTERFACE != 0)
        .then_some(
            row.MediaConnectState
                == windows_sys::Win32::NetworkManagement::Ndis::MediaConnectStateConnected,
        )
}

pub(super) fn bind_socket(socket: &socket2::Socket, index: u32, ipv6: bool) -> io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{
        IP_UNICAST_IF, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_IF, setsockopt,
    };
    if index == 0 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // Winsock expects network byte order for IPv4 and host byte order for IPv6.
    let (level, option, value) = if ipv6 {
        (IPPROTO_IPV6, IPV6_UNICAST_IF, index)
    } else {
        (IPPROTO_IP, IP_UNICAST_IF, index.to_be())
    };
    // SAFETY: the socket and the DWORD option both live through this synchronous call.
    let result = unsafe {
        setsockopt(
            socket.as_raw_socket() as _,
            level,
            option,
            std::ptr::from_ref(&value).cast(),
            size_of_val(&value) as i32,
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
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
