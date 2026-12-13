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

mod style;
mod view;

const HISTORY_LIMIT: usize = 80;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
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
            .with_inner_size([500.0, 608.0])
            .with_min_inner_size([380.0, 440.0]),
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
    missing_driver: bool,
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
            missing_driver: false,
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
            password: Zeroizing::new(String::new()),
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
        {
            self.missing_driver = platform::npcap_path().is_ok_and(|path| !path.is_file());
        }
        match platform::interfaces() {
            Ok(list) => {
                if self.settings.nic.is_empty()
                    && let Some(nic) = list.iter().find(|i| i.up && i.is_wired())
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

    fn connect(&mut self) -> Result<()> {
        let nic = self
            .adapters
            .iter()
            .find(|i| i.name == self.settings.nic)
            .context("Select an available Ethernet adapter")?;
        let mut settings = self.settings.clone();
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
        if let Some(worker) = &self.worker {
            let mut activity = worker.activity.lock().unwrap_or_else(|e| e.into_inner());
            self.online = activity.online;
            if let Some(nic) = activity.interface.take()
                && let Some(selected) = self.adapters.iter_mut().find(|i| i.index == nic.index && i.mac == nic.mac)
            {
                self.settings.nic.clone_from(&nic.name);
                *selected = nic;
            }
            self.last.append(&mut activity.lines);
            self.last.drain(..self.last.len().saturating_sub(HISTORY_LIMIT));
        }
        if self.worker.as_ref().is_some_and(|w| w.task.is_finished())
            && let Some(worker) = self.worker.take()
        {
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
        if self.worker.is_some() || self.query.is_some() {
            ctx.request_repaint_after(Duration::from_millis(180));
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

    #[test]
    fn desktop_masks_secrets_and_resolves_without_login() -> Result<()> {
        let config = tempfile::NamedTempFile::new()?;
        let mut args = command().try_get_matches_from([
            "WixStone".as_ref(),
            "--gui".as_ref(),
            "-C".as_ref(),
            config.path().as_os_str(),
        ])?;
        let settings = Document::load(&args)?.settings(&mut args)?;
        let mut desktop = Desktop::new(settings, false);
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
        let frame = ctx.run(egui::RawInput::default(), |ctx| desktop.draw(ctx));
        let painted = format!("{:?}", frame.shapes);
        assert!(painted.contains("test-account"));
        assert!(!painted.contains("secret-on-screen"));
        assert_eq!(config.as_file().metadata()?.len(), 0);
        Ok(())
    }
}
