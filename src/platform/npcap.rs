//! Windows driver setup is opt-in and independent of the login session.
mod download;
mod installer;

use std::sync::Mutex;
use std::time::Duration;

use super::windows::service_status;
use anyhow::{Context, Result, bail, ensure};
use windows_sys::Win32::{
    Foundation::{
        ERROR_CANCELLED, ERROR_FAIL_NOACTION_REBOOT, ERROR_INSTALL_ALREADY_RUNNING,
        ERROR_INSTALL_PLATFORM_UNSUPPORTED, ERROR_SERVICE_ALREADY_RUNNING,
        ERROR_SUCCESS_REBOOT_REQUIRED,
    },
    System::Services::{SERVICE_RUNNING, SERVICE_STOPPED},
};

pub(crate) use installer::Source;

pub(crate) const INSTALLER: &str = "npcap-1.90.exe";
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

pub(crate) fn required_action() -> Result<Option<Action>> {
    let path = super::npcap_path()?;
    if path.try_exists()? && path.with_file_name("Packet.dll").try_exists()? {
        match service_status("npcap").context("query Npcap driver")? {
            Some(SERVICE_RUNNING) => {
                super::pcap::library()?;
                return Ok(None);
            }
            Some(SERVICE_STOPPED) => return Ok(Some(Action::Start)),
            Some(state) => bail!("Npcap service is transitioning ({state})"),
            None => {}
        }
    }
    Ok(Some(Action::Install(Source::locate()?)))
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Stage {
    #[default]
    Checking,
    Downloading(u8),
    Verifying,
    Authorizing,
    Waiting,
    Cancelled,
}

impl Stage {
    pub(crate) fn can_cancel(self) -> bool {
        matches!(
            self,
            Self::Checking | Self::Downloading(_) | Self::Verifying
        )
    }
}

#[derive(Default)]
pub(crate) struct Progress(Mutex<Stage>);

impl Progress {
    pub(crate) fn stage(&self) -> Stage {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn cancel(&self) {
        let mut stage = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if stage.can_cancel() {
            *stage = Stage::Cancelled;
        }
    }

    // Cancellation and the handoff to Windows must be mutually exclusive.
    fn advance(&self, next: Stage) -> Result<()> {
        let mut stage = self.0.lock().unwrap_or_else(|e| e.into_inner());
        ensure!(*stage != Stage::Cancelled, "Npcap setup cancelled");
        *stage = next;
        Ok(())
    }
}

impl Action {
    pub(crate) fn run(self, progress: &Progress) -> Result<Outcome> {
        let result = self.setup(progress);
        if progress.stage() == Stage::Cancelled {
            Ok(Outcome::Cancelled)
        } else {
            result
        }
    }

    fn setup(&self, progress: &Progress) -> Result<Outcome> {
        let Some(current) = required_action()? else {
            return Ok(Outcome::Ready);
        };
        ensure!(&current == self, "Npcap setup changed, refresh and retry");
        let code = match self {
            Self::Install(source) => source.install(progress)?,
            Self::Start => {
                progress.advance(Stage::Authorizing)?;
                installer::start_driver()?
            }
        };
        progress.advance(Stage::Waiting)?;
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
    fn cancellation_prevents_setup_handoff_and_leaves_windows_in_control_afterwards() -> Result<()>
    {
        let download = Progress::default();
        download.advance(Stage::Downloading(42))?;
        download.cancel();
        assert!(download.advance(Stage::Downloading(43)).is_err());
        assert!(download.advance(Stage::Authorizing).is_err());
        let verified = Progress::default();
        verified.advance(Stage::Verifying)?;
        verified.cancel();
        assert!(verified.advance(Stage::Authorizing).is_err());
        let handed_off = Progress::default();
        handed_off.advance(Stage::Authorizing)?;
        handed_off.cancel();
        assert_eq!(handed_off.stage(), Stage::Authorizing);
        Ok(())
    }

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
