//! Minimal pcap ABI for macOS and Npcap. Symbols cannot outlive the library.
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::ptr::{self, NonNull};
use std::time::Duration;

#[cfg(windows)]
use anyhow::Context;
use anyhow::{Result, bail, ensure};
use libloading::Library;

use super::Interface;

#[repr(C)]
struct Header {
    #[cfg(windows)]
    timestamp: [i32; 2],
    #[cfg(unix)]
    timestamp: libc::timeval,
    captured: u32,
    original: u32,
}

#[repr(C)]
struct Program {
    length: u32,
    instructions: *mut c_void,
}

type Handle = *mut c_void;
type Open = unsafe extern "C" fn(*const c_char, c_int, c_int, c_int, *mut c_char) -> Handle;
type Close = unsafe extern "C" fn(Handle);
type Datalink = unsafe extern "C" fn(Handle) -> c_int;
type Nonblock = unsafe extern "C" fn(Handle, c_int, *mut c_char) -> c_int;
type Compile = unsafe extern "C" fn(Handle, *mut Program, *const c_char, c_int, u32) -> c_int;
type Filter = unsafe extern "C" fn(Handle, *mut Program) -> c_int;
type Free = unsafe extern "C" fn(*mut Program);
type Error = unsafe extern "C" fn(Handle) -> *const c_char;
type SendPacket = unsafe extern "C" fn(Handle, *const u8, c_int) -> c_int;
type Next = unsafe extern "C" fn(Handle, *mut *const Header, *mut *const u8) -> c_int;

pub struct Link {
    handle: NonNull<c_void>,
    close: Close,
    error: Error,
    send: SendPacket,
    next: Next,
    _library: Library,
}

#[cfg(windows)]
pub(super) fn library() -> Result<Library> {
    use libloading::os::windows::{
        self, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    let path = super::npcap_path()?;
    // SAFETY: restrict DLL lookup to the system driver directory and System32.
    let dll = unsafe {
        windows::Library::load_with_flags(
            path,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    }
    .context("WixStone direct requires Npcap in System32\\Npcap. For a Windows wired profile use --system-lan -n <interface>")?;
    let lib = Library::from(dll);
    // SAFETY: pcap_lib_version returns a library-owned, NUL-terminated string.
    // Inspect it before the library can be unloaded.
    let is_npcap = unsafe {
        let version = lib.get::<unsafe extern "C" fn() -> *const c_char>(c"pcap_lib_version")?();
        !version.is_null() && CStr::from_ptr(version).to_bytes().starts_with(b"Npcap ")
    };
    ensure!(
        is_npcap,
        "Expected Npcap in System32\\Npcap. Repair the Npcap installation."
    );
    Ok(lib)
}

#[cfg(unix)]
fn library() -> Result<Library> {
    // SAFETY: use the system pcap library at its absolute location.
    Ok(unsafe { Library::new("/usr/lib/libpcap.A.dylib") }?)
}

impl Link {
    pub fn open(interface: &Interface, arp: bool) -> Result<Self> {
        #[cfg(windows)]
        let name = CString::new(super::windows::device(interface.index)?)?;
        #[cfg(unix)]
        let name = CString::new(interface.name.as_bytes())?;
        let lib = library()?;
        let mut error = [0 as c_char; 256];
        // SAFETY: symbols follow the pcap ABI. Link owns the library, handle and function pointers together.
        unsafe {
            let open = *lib.get::<Open>(c"pcap_open_live")?;
            let close = *lib.get::<Close>(c"pcap_close")?;
            let datalink = *lib.get::<Datalink>(c"pcap_datalink")?;
            let nonblock = *lib.get::<Nonblock>(c"pcap_setnonblock")?;
            let compile = *lib.get::<Compile>(c"pcap_compile")?;
            let filter = *lib.get::<Filter>(c"pcap_setfilter")?;
            let free = *lib.get::<Free>(c"pcap_freecode")?;
            let get_error = *lib.get::<Error>(c"pcap_geterr")?;
            let send = *lib.get::<SendPacket>(c"pcap_sendpacket")?;
            let next = *lib.get::<Next>(c"pcap_next_ex")?;
            let ptr = open(name.as_ptr(), 2048, 0, 50, error.as_mut_ptr());
            let Some(handle) = NonNull::new(ptr) else {
                bail!("pcap: {}", CStr::from_ptr(error.as_ptr()).to_string_lossy())
            };
            let link = Self {
                handle,
                close,
                error: get_error,
                send,
                next,
                _library: lib,
            };
            ensure!(
                datalink(ptr) == 1,
                "interface does not expose Ethernet frames"
            );
            ensure!(
                nonblock(ptr, 1, error.as_mut_ptr()) == 0,
                "pcap: {}",
                CStr::from_ptr(error.as_ptr()).to_string_lossy()
            );
            let expression = if arp {
                c"ether proto 0x888e or arp"
            } else {
                c"ether proto 0x888e"
            };
            let mut program = Program {
                length: 0,
                instructions: ptr::null_mut(),
            };
            ensure!(
                compile(ptr, &mut program, expression.as_ptr(), 1, u32::MAX) == 0,
                "{}",
                link.last_error()
            );
            let status = filter(ptr, &mut program);
            free(&mut program);
            ensure!(status == 0, "{}", link.last_error());
            Ok(link)
        }
    }

    fn last_error(&self) -> String {
        // SAFETY: pcap_geterr returns a C string valid until the handle's next operation.
        unsafe {
            CStr::from_ptr((self.error)(self.handle.as_ptr()))
                .to_string_lossy()
                .into_owned()
        }
    }

    pub fn send(&mut self, frame: &[u8]) -> Result<()> {
        // SAFETY: pcap_sendpacket reads exactly the borrowed slice during this call.
        let status = unsafe {
            (self.send)(
                self.handle.as_ptr(),
                frame.as_ptr(),
                frame.len().try_into()?,
            )
        };
        ensure!(status == 0, "pcap send: {}", self.last_error());
        Ok(())
    }

    pub fn receive(&mut self, buffer: &mut [u8]) -> Result<usize> {
        let (mut header, mut data) = (ptr::null(), ptr::null());
        // SAFETY: pcap_next_ex initializes both pointers on success and retains
        // the captured bytes until the next call. Copy before releasing &mut self.
        unsafe {
            match (self.next)(self.handle.as_ptr(), &mut header, &mut data) {
                0 => {
                    std::thread::sleep(Duration::from_millis(20));
                    Ok(0)
                }
                1 if !header.is_null() && !data.is_null() => {
                    let len = (*header).captured as usize;
                    if len > buffer.len() || (*header).captured != (*header).original {
                        return Ok(0);
                    }
                    buffer[..len].copy_from_slice(std::slice::from_raw_parts(data, len));
                    Ok(len)
                }
                _ => bail!("pcap receive: {}", self.last_error()),
            }
        }
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        // SAFETY: Link uniquely owns this handle and closes it before unloading pcap.
        unsafe {
            (self.close)(self.handle.as_ptr());
        }
    }
}
