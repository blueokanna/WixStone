use std::ffi::c_void;
use std::io;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use windows_sys::Win32::Networking::WinHttp::*;
use windows_sys::core::w;

use super::{INSTALLER, Progress, SIZE, Stage};

struct Handle(*mut c_void);

impl Handle {
    fn new(handle: *mut c_void) -> io::Result<Self> {
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(handle))
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: each successful WinHTTP open transfers one handle to this wrapper.
        unsafe { WinHttpCloseHandle(self.0) };
    }
}

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub(super) fn fetch(progress: &Progress) -> Result<Vec<u8>> {
    let deadline = Instant::now() + Duration::from_secs(45);
    for attempt in 1..=3 {
        progress.advance(Stage::Downloading(0))?;
        let result = request(deadline, progress);
        let transient = result
            .as_ref()
            .err()
            .and_then(|e| e.downcast_ref::<io::Error>())
            .and_then(io::Error::raw_os_error)
            .is_some_and(|code| {
                matches!(
                    code as u32,
                    ERROR_WINHTTP_CANNOT_CONNECT
                        | ERROR_WINHTTP_CONNECTION_ERROR
                        | ERROR_WINHTTP_TIMEOUT
                        | ERROR_WINHTTP_NAME_NOT_RESOLVED
                )
            });
        if !transient || attempt == 3 || Instant::now() >= deadline {
            return result.context("HTTPS download from npcap.com failed");
        }
        std::thread::sleep(Duration::from_millis(300 * attempt));
    }
    unreachable!()
}

fn request(deadline: Instant, progress: &Progress) -> Result<Vec<u8>> {
    let path: Vec<_> = format!("/dist/{INSTALLER}")
        .encode_utf16()
        .chain([0])
        .collect();
    let disabled =
        WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_AUTHENTICATION | WINHTTP_DISABLE_COOKIES;
    let mut status = 0u32;
    let mut length = size_of::<u32>() as u32;
    // SAFETY: all calls are synchronous. Strings are NUL-terminated, each parent handle
    // outlives its children, and each output buffer has the stated byte capacity.
    unsafe {
        let session = Handle::new(WinHttpOpen(
            w!("WixStone"),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            null(),
            null(),
            0,
        ))?;
        check(WinHttpSetTimeouts(session.0, 5000, 8000, 8000, 10000))?;
        let server = Handle::new(WinHttpConnect(
            session.0,
            w!("npcap.com"),
            INTERNET_DEFAULT_HTTPS_PORT,
            0,
        ))?;
        let request = Handle::new(WinHttpOpenRequest(
            server.0,
            w!("GET"),
            path.as_ptr(),
            null(),
            null(),
            null(),
            WINHTTP_FLAG_SECURE,
        ))?;
        check(WinHttpSetOption(
            request.0,
            WINHTTP_OPTION_DISABLE_FEATURE,
            (&raw const disabled).cast(),
            length,
        ))?;
        check(WinHttpSendRequest(request.0, null(), 0, null(), 0, 0, 0))?;
        check(WinHttpReceiveResponse(request.0, null_mut()))?;
        check(WinHttpQueryHeaders(
            request.0,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            null(),
            (&raw mut status).cast(),
            &mut length,
            null_mut(),
        ))?;
        ensure!(status == 200, "npcap.com returned HTTP {status}");
        let mut bytes = Vec::with_capacity(SIZE);
        let mut chunk = [0u8; 16384];
        loop {
            progress.advance(Stage::Downloading((bytes.len() * 100 / SIZE) as u8))?;
            ensure!(Instant::now() < deadline, "Npcap download timed out");
            let mut read = 0;
            check(WinHttpReadData(
                request.0,
                chunk.as_mut_ptr().cast(),
                chunk.len() as u32,
                &mut read,
            ))?;
            if read == 0 {
                ensure!(bytes.len() == SIZE, "incomplete Npcap installer");
                return Ok(bytes);
            }
            ensure!(
                bytes.len() + read as usize <= SIZE,
                "unexpected Npcap installer size"
            );
            bytes.extend_from_slice(&chunk[..read as usize]);
        }
    }
}
