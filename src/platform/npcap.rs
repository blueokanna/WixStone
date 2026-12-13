//! Windows driver setup is opt-in and independent of the login session.
mod download;
mod installer;

use std::io;
use std::ptr::null;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use windows_sys::Win32::{
    Foundation::{
        ERROR_CANCELLED, ERROR_FAIL_NOACTION_REBOOT, ERROR_INSTALL_ALREADY_RUNNING,
        ERROR_INSTALL_PLATFORM_UNSUPPORTED, ERROR_SERVICE_ALREADY_RUNNING,
        ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SUCCESS_REBOOT_REQUIRED,
    },
    System::Services::*,
};
use windows_sys::core::w;

pub(crate) use installer::Source;

const INSTALLER: &str = "npcap-1.90.exe";
const SIZE: usize = 1_325_256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Action {
    Install(Source),
    Start,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Ready,
    Cancelled,
    Restart,
}

struct Service(SC_HANDLE);

impl Drop for Service {
    fn drop(&mut self) {
        // SAFETY: this wrapper owns exactly one successfully opened service handle.
        unsafe { CloseServiceHandle(self.0) };
    }
}

fn service_status() -> io::Result<Option<u32>> {
    // SAFETY: both service handles are live for the query and the output is writable.
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err(io::Error::last_os_error());
        }
        let manager = Service(scm);
        let service = OpenServiceW(manager.0, w!("npcap"), SERVICE_QUERY_STATUS);
        if service.is_null() {
            let error = io::Error::last_os_error();
            return if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
                Ok(None)
            } else {
                Err(error)
            };
        }
        let driver = Service(service);
        let mut status = SERVICE_STATUS::default();
        if QueryServiceStatus(driver.0, &mut status) == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Some(status.dwCurrentState))
    }
}

pub(crate) fn required_action() -> Result<Option<Action>> {
    let path = super::npcap_path()?;
    if path.try_exists()? && path.with_file_name("Packet.dll").try_exists()? {
        match service_status().context("query Npcap driver")? {
            Some(SERVICE_RUNNING) => {
                let library = super::pcap::library()?;
                // SAFETY: check the documented pcap_lib_version export without opening an adapter.
                unsafe {
                    library.get::<unsafe extern "C" fn() -> *const std::ffi::c_char>(
                        c"pcap_lib_version",
                    )?
                };
                return Ok(None);
            }
            Some(SERVICE_STOPPED) => return Ok(Some(Action::Start)),
            Some(state) => bail!("Npcap service is transitioning ({state})"),
            None => {}
        }
    }
    Ok(Some(Action::Install(Source::locate()?)))
}

impl Action {
    pub(crate) fn run(self) -> Result<Outcome> {
        let Some(current) = required_action()? else {
            return Ok(Outcome::Ready);
        };
        ensure!(current == self, "Npcap setup changed, refresh and retry");
        let code = match &self {
            Self::Install(source) => source.install()?,
            Self::Start => installer::start_driver()?,
        };
        self.finish(code, || {
            required_action().is_ok_and(|action| action.is_none())
        })
    }

    fn finish(&self, code: u32, ready: impl Fn() -> bool) -> Result<Outcome> {
        match (self, code) {
            (_, ERROR_CANCELLED) | (Self::Install(_), 1) => return Ok(Outcome::Cancelled),
            (Self::Install(_), ERROR_SUCCESS_REBOOT_REQUIRED | ERROR_FAIL_NOACTION_REBOOT) => {
                return Ok(Outcome::Restart);
            }
            (Self::Install(_), ERROR_INSTALL_ALREADY_RUNNING) => {
                bail!("another installation is in progress")
            }
            (Self::Install(_), ERROR_INSTALL_PLATFORM_UNSUPPORTED) => {
                bail!("unsupported Windows version")
            }
            (_, 0) | (Self::Start, ERROR_SERVICE_ALREADY_RUNNING) => {}
            _ if ready() => return Ok(Outcome::Ready),
            _ => bail!("Npcap setup exited with code {code}"),
        }
        for _ in 0..20 {
            if ready() {
                return Ok(Outcome::Ready);
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        bail!("Npcap driver is not ready after setup")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_reboot_cancel_and_verified_setup() -> Result<()> {
        let install = Action::Install(Source::Official);
        assert_eq!(install.finish(1, || false)?, Outcome::Cancelled);
        assert_eq!(
            Action::Start.finish(ERROR_CANCELLED, || false)?,
            Outcome::Cancelled
        );
        assert_eq!(install.finish(3010, || true)?, Outcome::Restart);
        assert!(install.finish(2, || false).is_err());
        assert_eq!(install.finish(2, || true)?, Outcome::Ready);
        assert_eq!(Action::Start.finish(1056, || true)?, Outcome::Ready);
        Ok(())
    }
}
