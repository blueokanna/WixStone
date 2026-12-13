use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};

use super::{INTERRUPTED, interrupted};

const CONTROL: &str = "/var/run/WixStone.sock";
const LOCK: &str = "/var/run/WixStone.pid";

pub fn effective_uid() -> u32 {
    // SAFETY: geteuid takes no pointers and has no preconditions.
    unsafe { libc::geteuid() }
}

fn lock_file() -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(LOCK)
}

pub fn stop() -> Result<()> {
    let lock = lock_file()?;
    let running = || match lock.try_lock() {
        Ok(()) => Ok(false),
        Err(fs::TryLockError::WouldBlock) => Ok(true),
        Err(fs::TryLockError::Error(error)) => Err(error),
    };
    if !running()? {
        return Ok(());
    }
    UnixDatagram::unbound()?
        .send_to(b"stop", CONTROL)
        .context("request client shutdown")?;
    let start = Instant::now();
    while running()? {
        ensure!(
            start.elapsed() < Duration::from_secs(10),
            "shutdown timed out"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

pub struct Instance {
    _lock: File,
    socket: UnixDatagram,
    startup: Option<UnixStream>,
    signals: Vec<signal_hook_registry::SigId>,
}

impl Instance {
    pub fn acquire(mode: u8) -> Result<Self> {
        let mut lock = lock_file().with_context(|| format!("open {LOCK}"))?;
        lock.try_lock()
            .context("another client holds the session lock")?;
        match fs::remove_file(CONTROL) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        let socket = UnixDatagram::bind(CONTROL)?;
        fs::set_permissions(CONTROL, fs::Permissions::from_mode(0o600))?;
        socket.set_nonblocking(true)?;
        let startup = if mode != 0 { Some(detach(mode)?) } else { None };
        lock.set_len(0)?;
        writeln!(lock, "{}", std::process::id())?;
        let mut instance = Self {
            _lock: lock,
            socket,
            startup,
            signals: Vec::new(),
        };
        for signal in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT] {
            // SAFETY: the handler performs only an atomic store to static storage.
            let id = unsafe {
                signal_hook_registry::register(signal, || {
                    INTERRUPTED.store(true, Ordering::Relaxed)
                })?
            };
            instance.signals.push(id);
        }
        Ok(instance)
    }

    pub fn ready(&mut self) -> io::Result<()> {
        if let Some(mut parent) = self.startup.take() {
            parent.write_all(&[1])?;
        }
        Ok(())
    }

    pub fn stopping(&self) -> bool {
        let mut buf = [0; 8];
        if matches!(self.socket.recv(&mut buf), Ok(4)) && &buf[..4] == b"stop" {
            INTERRUPTED.store(true, Ordering::Relaxed);
        }
        interrupted()
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        for id in self.signals.drain(..) {
            signal_hook_registry::unregister(id);
        }
        let _ = fs::remove_file(CONTROL);
    }
}

fn detach(mode: u8) -> Result<UnixStream> {
    let (mut parent, child) = UnixStream::pair()?;
    let null = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/null")?;
    let log = if mode == 3 {
        Some(
            OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open("/var/log/WixStone.log")?,
        )
    } else {
        None
    };
    // SAFETY: only the single-threaded CLI can detach. All redirected files remain live across fork.
    unsafe {
        match libc::fork() {
            -1 => return Err(io::Error::last_os_error().into()),
            0 => {}
            _ => {
                drop(child);
                let mut ack = [0];
                let ok = parent.read_exact(&mut ack).is_ok() && ack == [1];
                if !ok {
                    eprintln!("WixStone: background startup failed");
                }
                libc::_exit(i32::from(!ok));
            }
        }
        ensure!(
            libc::setsid() != -1,
            "setsid failed: {}",
            io::Error::last_os_error()
        );
        if libc::dup2(null.as_raw_fd(), 0) == -1 {
            return Err(io::Error::last_os_error().into());
        }
        if mode != 2 {
            let out = log.as_ref().unwrap_or(&null).as_raw_fd();
            if libc::dup2(out, 1) == -1 || libc::dup2(out, 2) == -1 {
                return Err(io::Error::last_os_error().into());
            }
        }
    }
    Ok(child)
}
