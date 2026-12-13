#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::thread::{Builder, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, ensure};
use eframe::egui;
use zeroize::{Zeroize, Zeroizing};

use crate::config::Settings;
use crate::dns::Servers;
use crate::platform::{self, Interface};
use crate::runtime;

#[cfg(windows)]
mod driver;
mod style;
mod view;

#[cfg(windows)]
use driver::Driver;

const HISTORY_LIMIT: usize = 80;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
enum Page {
    Connect,
    Network,
    Settings,
    Activity,
}

pub fn open(settings: Settings) -> Result<()> {
    ensure!(settings.daemon == 0, "--gui requires -b0");
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_icon(style::icon())
            .with_inner_size([484.0, 580.0])
            .with_min_inner_size([380.0, 420.0]),
        ..Default::default()
    };
    eframe::run_native(
        "WixStone",
        options,
        Box::new(move |cc| {
            let chinese = style::configure(&cc.egui_ctx);
            Ok(Box::new(Desktop::new(settings, chinese)))
        }),
    )
    .map_err(|e| anyhow!("desktop initialization failed: {e}"))
}

#[derive(Default)]
struct Activity {
    interface: Option<Interface>,
    online: bool,
    lines: VecDeque<String>,
}

struct Worker {
    task: JoinHandle<Result<()>>,
    activity: Arc<Mutex<Activity>>,
    stopping: bool,
}

impl Worker {
    fn start(settings: Settings, mut nic: Interface) -> Result<Self> {
        let activity = Arc::new(Mutex::new(Activity::default()));
        let output = activity.clone();
        platform::set_interrupted(false);
        let task = Builder::new().name("802.1X".into()).spawn(move || {
            let start = Instant::now();
            let report = |online, interface: &Interface, text: &str| {
                let mut activity = output.lock().unwrap_or_else(|e| e.into_inner());
                activity.interface = Some(interface.clone());
                activity.online = online && interface.up;
                if activity.lines.len() == HISTORY_LIMIT {
                    activity.lines.pop_front();
                }
                let t = start.elapsed().as_secs();
                activity
                    .lines
                    .push_back(format!("{:02}:{:02}   {text}", t / 60, t % 60));
            };
            let profile = settings.profile()?;
            nic.refresh()?;
            ensure!(
                nic.name == settings.nic,
                "Adapter renamed, refresh the list"
            );
            runtime::connect(settings, nic, profile, &report)
        })?;
        Ok(Self {
            task,
            activity,
            stopping: false,
        })
    }

    fn stop(&mut self) {
        self.stopping = true;
        platform::set_interrupted(true);
    }
}

struct Desktop {
    chinese: bool,
    page: Page,
    online: bool,
    #[cfg(windows)]
    driver: Driver,
    settings: Settings,
    adapters: Vec<Interface>,
    password: Zeroizing<String>,
    data: String,
    dns: [String; 2],
    host: String,
    query: Option<JoinHandle<Result<String>>>,
    answer: String,
    worker: Option<Worker>,
    last: VecDeque<String>,
    error: String,
}

impl Desktop {
    fn new(settings: Settings, chinese: bool) -> Self {
        let mut app = Self {
            chinese,
            page: Page::Connect,
            online: false,
            #[cfg(windows)]
            driver: Driver::Ready,
            data: settings
                .data
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
            dns: [
                settings.dns.v4.map(|ip| ip.to_string()).unwrap_or_default(),
                settings.dns.v6.map(|ip| ip.to_string()).unwrap_or_default(),
            ],
            settings,
            adapters: Vec::new(),
            password: Zeroizing::new(String::with_capacity(64)),
            host: String::new(),
            worker: None,
            query: None,
            answer: String::new(),
            last: VecDeque::new(),
            error: String::new(),
        };
        app.refresh();
        app
    }

    fn refresh(&mut self) {
        #[cfg(windows)]
        if !matches!(self.driver, Driver::Working(_) | Driver::Restart) {
            self.driver = Driver::detect();
        }
        match platform::interfaces() {
            Ok(list) => {
                if self.settings.nic.is_empty()
                    && let Some(nic) = list
                        .iter()
                        .find(|i| i.up && i.is_wired())
                        .or_else(|| list.iter().find(|i| i.up))
                        .or_else(|| list.first())
                {
                    self.settings.nic.clone_from(&nic.name);
                }
                self.adapters = list;
                self.error.clear();
            }
            Err(e) => {
                self.adapters.clear();
                self.error = format!("{e:#}");
            }
        }
    }

    fn adapter(&self) -> Option<&Interface> {
        self.adapters.iter().find(|i| i.name == self.settings.nic)
    }

    fn connect(&mut self) -> Result<()> {
        let nic = self
            .adapter()
            .context("Select an available Ethernet adapter")?;
        let mut settings = self.settings.clone();
        if settings.mode == crate::protocol::Mode::Cernet {
            settings.wired = false;
            settings.verification = crate::profile::Verification::Auto;
        }
        settings.dns = Servers::parse(self.dns[0].trim(), self.dns[1].trim())?;
        settings.data = (!self.data.trim().is_empty()).then(|| self.data.trim().into());
        if !self.password.is_empty() {
            settings.password = Zeroizing::new(self.password.as_bytes().to_owned());
        }
        settings.validate_login()?;
        self.worker = Some(Worker::start(settings, nic.clone())?);
        self.password.zeroize();
        self.settings.password.zeroize();
        self.error.clear();
        self.last.clear();
        Ok(())
    }

    fn resolve(&mut self) -> Result<()> {
        let dns = Servers::parse(self.dns[0].trim(), self.dns[1].trim())?;
        let host = crate::dns::hostname(self.host.trim())?;
        self.answer.clear();
        self.query = Some(Builder::new().name("dns-lookup".into()).spawn(move || {
            let addresses = dns.resolve(&host)?;
            Ok(addresses
                .iter()
                .map(|ip| format!("{}    {ip}", if ip.is_ipv4() { "A" } else { "AAAA" }))
                .collect::<Vec<_>>()
                .join("\n"))
        })?);
        Ok(())
    }

    fn poll(&mut self, ctx: &egui::Context) {
        #[cfg(windows)]
        self.poll_driver(ctx);
        let finished = self.worker.as_ref().is_some_and(|w| w.task.is_finished());
        if let Some(worker) = &self.worker {
            let mut activity = worker.activity.lock().unwrap_or_else(|e| e.into_inner());
            self.online = activity.online;
            if let Some(nic) = activity.interface.take()
                && let Some(selected) = self
                    .adapters
                    .iter_mut()
                    .find(|i| i.index == nic.index && i.mac == nic.mac)
            {
                self.settings.nic.clone_from(&nic.name);
                *selected = nic;
            }
            if !activity.lines.is_empty() {
                self.last.append(&mut activity.lines);
                self.last
                    .drain(..self.last.len().saturating_sub(HISTORY_LIMIT));
            }
        }
        if finished && let Some(worker) = self.worker.take() {
            self.online = false;
            self.error = match worker.task.join() {
                Ok(Ok(())) => String::new(),
                Ok(Err(e)) => format!("{e:#}"),
                Err(_) => "Authentication worker exited unexpectedly".into(),
            };
        }
        if self.query.as_ref().is_some_and(JoinHandle::is_finished)
            && let Some(task) = self.query.take()
        {
            self.answer = match task.join() {
                Ok(Ok(answer)) => answer,
                Ok(Err(e)) => format!("{e:#}"),
                Err(_) => "DNS worker exited unexpectedly".into(),
            };
        }
        if self.query.is_some()
            || self
                .worker
                .as_ref()
                .is_some_and(|w| w.stopping || !self.online)
        {
            ctx.request_repaint_after(Duration::from_millis(180));
        } else if self.worker.is_some() {
            ctx.request_repaint_after(Duration::from_secs(1));
        }
    }
}

impl Drop for Desktop {
    fn drop(&mut self) {
        if let Some(mut w) = self.worker.take() {
            w.stop();
            let _ = w.task.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Document, command};

    fn desktop(config: &tempfile::NamedTempFile) -> Result<Desktop> {
        let mut args = command().try_get_matches_from([
            "WixStone".as_ref(),
            "--gui".as_ref(),
            "-C".as_ref(),
            config.path().as_os_str(),
        ])?;
        let settings = Document::load(&args)?.settings(&mut args)?;
        Ok(Desktop::new(settings, false))
    }

    #[test]
    fn editing_credentials_invalidates_any_loaded_password() -> Result<()> {
        let config = tempfile::NamedTempFile::new()?;
        let mut app = desktop(&config)?;
        let ctx = egui::Context::default();
        let render = |app: &mut Desktop, events| {
            let input = egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(380.0, 580.0),
                )),
                events,
                ..Default::default()
            };
            ctx.run_ui(input, |ui| app.draw(ui)).textures_delta.clear();
        };
        render(&mut app, vec![]);
        app.settings.password.extend_from_slice(b"loaded");
        let password = egui::Id::unique("password");
        ctx.memory_mut(|m| m.request_focus(password));
        render(&mut app, vec![egui::Event::Paste("replacement".into())]);
        assert!(app.settings.password.is_empty());
        assert_eq!(app.password.as_str(), "replacement");
        let state = egui::TextEdit::load_state(&ctx, password).unwrap();
        assert!(!state.undoer().has_undo(&Default::default()));
        ctx.memory_mut(|m| m.request_focus(egui::Id::unique("account")));
        render(&mut app, vec![egui::Event::Text("other".into())]);
        assert_eq!(app.settings.username, "other");
        assert!(app.password.is_empty());
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn driver_setup_never_submits_credentials_or_starts_twice() -> Result<()> {
        use crate::platform::npcap::Outcome;

        let config = tempfile::NamedTempFile::new()?;
        let mut app = desktop(&config)?;
        app.settings.username = "account".into();
        app.password.push_str("private");
        let ctx = egui::Context::default();
        for outcome in [Outcome::Cancelled, Outcome::Restart] {
            let restart = outcome == Outcome::Restart;
            let task = std::thread::spawn(move || Ok(outcome));
            let id = task.thread().id();
            app.driver = Driver::Working(task);
            app.enable_driver();
            app.refresh();
            assert!(matches!(&app.driver, Driver::Working(t) if t.thread().id() == id));
            let start = Instant::now();
            while matches!(app.driver, Driver::Working(_)) {
                app.poll(&ctx);
                ensure!(start.elapsed() < Duration::from_secs(3), "Setup stalled");
                std::thread::yield_now();
            }
            assert_eq!(matches!(app.driver, Driver::Restart), restart);
            assert!(app.worker.is_none());
            assert_eq!(app.password.as_str(), "private");
            assert!(app.last.iter().all(|entry| !entry.contains("private")));
        }
        Ok(())
    }

    #[test]
    fn failed_profile_load_releases_the_worker_and_clears_credentials() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let config = tempfile::NamedTempFile::new_in(dir.path())?;
        let mut app = desktop(&config)?;
        app.settings.username = "account".to_owned();
        app.password.push_str("private");
        app.settings.nic = "test-only".into();
        app.adapters = vec![Interface {
            name: app.settings.nic.clone(),
            index: 0,
            mac: [2; 6],
            ip: [0; 4].into(),
            ipv6: Default::default(),
            mask: [0; 4].into(),
            up: true,
        }];
        app.data = config.path().display().to_string();
        app.connect()?;
        assert!(app.password.is_empty() && app.settings.password.is_empty());
        let ctx = egui::Context::default();
        let start = Instant::now();
        while app.worker.is_some() {
            app.poll(&ctx);
            ensure!(start.elapsed() < Duration::from_secs(3), "Worker stalled");
            std::thread::yield_now();
        }
        assert!(!app.online);
        assert!(app.error.contains("invalid MPF"));
        assert!(!app.error.contains("private"));
        Ok(())
    }

    #[test]
    fn desktop_masks_secrets_and_resolves_without_login() -> Result<()> {
        let config = tempfile::NamedTempFile::new()?;
        let mut desktop = desktop(&config)?;
        desktop.settings.username = "test-account".to_owned();
        desktop.password.push_str("secret-on-screen");
        desktop.host = "::1".into();
        desktop.resolve()?;
        let ctx = egui::Context::default();
        let start = Instant::now();
        while desktop.query.is_some() {
            desktop.poll(&ctx);
            ensure!(
                start.elapsed() < Duration::from_secs(3),
                "GUI lookup stalled"
            );
            std::thread::yield_now();
        }
        assert!(desktop.worker.is_none());
        assert!(desktop.answer.contains("AAAA") && desktop.answer.contains("::1"));
        style::configure(&ctx);
        let mut frame = ctx.run_ui(egui::RawInput::default(), |ui| desktop.draw(ui));
        frame.textures_delta.clear();
        let painted = format!("{:?}", frame.shapes);
        assert!(painted.contains("test-account"));
        assert!(!painted.contains("secret-on-screen"));
        assert!(!painted.contains("V3/V4"));
        assert!(!painted.contains("DNS lookup"));
        assert_eq!(config.as_file().metadata()?.len(), 0);
        Ok(())
    }
}
