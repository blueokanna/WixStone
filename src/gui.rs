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

mod appearance;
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
            let chinese = style::load_fonts(&cc.egui_ctx);
            let appearance = appearance::Appearance::load();
            appearance.theme.apply(&cc.egui_ctx);
            Ok(Box::new(Desktop::new(settings, chinese, appearance)))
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
    fn start(settings: Settings, nic: Interface) -> Result<Self> {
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
    appearance: appearance::Appearance,
    page: Page,
    online: bool,
    #[cfg(windows)]
    driver: Driver,
    #[cfg(windows)]
    system: driver::SystemLan,
    settings: Settings,
    adapters: Vec<Interface>,
    last_scan: Instant,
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
    fn new(settings: Settings, chinese: bool, appearance: appearance::Appearance) -> Self {
        let mut app = Self {
            chinese,
            appearance,
            page: Page::Connect,
            online: false,
            #[cfg(windows)]
            driver: Driver::Ready,
            #[cfg(windows)]
            system: driver::SystemLan::default(),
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
            last_scan: Instant::now(),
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
        self.last_scan = Instant::now();
        match platform::interfaces() {
            Ok(list) => {
                self.update_adapters(list);
                self.error.clear();
            }
            Err(e) => {
                self.adapters.clear();
                self.error = format!("{e:#}");
            }
        }
    }

    fn update_adapters(&mut self, list: Vec<Interface>) {
        if let Some(previous) = self.adapter() {
            if let Some(current) = list
                .iter()
                .find(|nic| nic.index == previous.index && nic.mac == previous.mac)
            {
                self.settings.nic.clone_from(&current.name);
            } else {
                #[cfg(windows)]
                {
                    self.system.submitted = false;
                }
                self.answer.clear();
            }
        } else if self.settings.nic.is_empty()
            && let Some(nic) = platform::preferred_adapter(&list)
        {
            self.settings.nic.clone_from(&nic.name);
        }
        self.adapters = list;
    }

    fn poll_adapters(&mut self, ctx: &egui::Context) {
        if self.worker.is_some() || !matches!(self.page, Page::Connect | Page::Network) {
            return;
        }
        #[cfg(windows)]
        if self.system.task.is_some() || matches!(self.driver, Driver::Working(_)) {
            return;
        }
        let interval = Duration::from_secs(3);
        if self.last_scan.elapsed() >= interval {
            self.last_scan = Instant::now();
            #[cfg(windows)]
            if !self.system.selected
                && matches!(self.driver, Driver::Needs(_) | Driver::Unavailable(_))
            {
                self.driver = Driver::detect();
            }
            if let Ok(list) = platform::interfaces() {
                self.update_adapters(list);
            }
        }
        ctx.request_repaint_after(interval.saturating_sub(self.last_scan.elapsed()));
    }

    fn adapter(&self) -> Option<&Interface> {
        self.adapters.iter().find(|i| i.name == self.settings.nic)
    }

    fn connect(&mut self) -> Result<()> {
        ensure!(self.worker.is_none(), "Authentication already in progress");
        #[cfg(windows)]
        ensure!(
            !self.system.selected
                && self.system.task.is_none()
                && matches!(self.driver, Driver::Ready),
            "WixStone direct requires a ready Npcap driver"
        );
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
        let mut nic = self.adapter().cloned();
        let selected = !self.settings.nic.is_empty();
        let chinese = self.chinese;
        self.answer.clear();
        self.query = Some(Builder::new().name("dns-lookup".into()).spawn(move || {
            if selected
                && (dns.v4.is_some() || dns.v6.is_some())
                && host.parse::<std::net::IpAddr>().is_err()
            {
                nic.as_mut()
                    .context("Selected adapter unavailable")?
                    .refresh()?;
            }
            let addresses = dns.resolve_on(&host, nic.as_ref())?;
            let mut lines = Vec::new();
            let mut checked = [false; 2];
            for ip in addresses {
                let family = if ip.is_ipv4() { "A" } else { "AAAA" };
                lines.push(format!("{family}    {ip}"));
                let seen = &mut checked[usize::from(ip.is_ipv6())];
                if !*seen && !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast() {
                    *seen = true;
                    let label = if chinese {
                        "系统源地址"
                    } else {
                        "System source"
                    };
                    let route = platform::route_source(ip)
                        .map(|source| source.to_string())
                        .unwrap_or_else(|_| {
                            if chinese {
                                "不可用".into()
                            } else {
                                "unavailable".into()
                            }
                        });
                    lines.push(format!("{label}    {route}"));
                }
            }
            Ok(lines.join("\n"))
        })?);
        Ok(())
    }

    fn poll(&mut self, ctx: &egui::Context) {
        #[cfg(windows)]
        {
            self.poll_driver(ctx);
            self.poll_system(ctx);
        }
        self.poll_adapters(ctx);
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
        #[cfg(windows)]
        if let Driver::Working(setup) = std::mem::replace(&mut self.driver, Driver::Ready) {
            setup.progress.cancel();
            let _ = setup.task.join();
        }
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
        Ok(Desktop::new(settings, false, Default::default()))
    }

    fn render(
        ctx: &egui::Context,
        app: &mut Desktop,
        events: Vec<egui::Event>,
    ) -> egui::FullOutput {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(380.0, 420.0),
            )),
            events,
            ..Default::default()
        };
        let mut frame = ctx.run_ui(input, |ui| app.draw(ui));
        frame.textures_delta.clear();
        frame
    }

    #[cfg(windows)]
    #[test]
    fn direct_sign_in_opens_with_or_without_an_account_and_without_npcap() -> Result<()> {
        use crate::platform::npcap::{Action, Source};
        for account in ["", "campus-account"] {
            let config = tempfile::NamedTempFile::new()?;
            std::fs::write(config.path(), format!("[WixStone]\nUsername={account}\n"))?;
            let mut app = desktop(&config)?;
            assert!(!app.system.selected);
            app.driver = Driver::Needs(Action::Install(Source::Official));
            let ctx = egui::Context::default();
            app.appearance.theme.apply(&ctx);
            let frame = render(&ctx, &mut app, vec![]);
            let painted = format!("{:?}", frame.shapes);
            assert!(painted.contains("Enable Npcap") && painted.contains("Enter password"));
            assert!(painted.contains(if account.is_empty() {
                "Campus account"
            } else {
                account
            }));
            assert!(app.worker.is_none() && app.system.task.is_none());
        }
        Ok(())
    }

    #[test]
    fn theme_controls_preserve_login_state_and_only_persist_the_theme() -> Result<()> {
        use appearance::{Appearance, Theme};
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("theme");
        let config = tempfile::NamedTempFile::new_in(dir.path())?;
        let mut app = desktop(&config)?;
        let ctx = egui::Context::default();
        app.appearance = Appearance::from_path(Some(path.clone()));
        app.appearance.theme.apply(&ctx);
        app.password.push_str("private-test-value");
        app.settings.username = "campus-account".into();
        app.last.push_back("session-event".into());
        let adapter = app.settings.nic.clone();
        for (theme, key) in [
            (Theme::Dark, "dark"),
            (Theme::Amoled, "amoled"),
            (Theme::Light, "light"),
        ] {
            app.page = Page::Settings;
            let frame = render(&ctx, &mut app, vec![]);
            let pos = frame
                .shapes
                .iter()
                .find_map(|s| match &s.shape {
                    egui::Shape::Text(text) if text.galley.text() == theme.label(false) => {
                        Some(text.visual_bounding_rect().center())
                    }
                    _ => None,
                })
                .context("appearance choice missing")?;
            let click = |pressed| egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Default::default(),
            };
            render(
                &ctx,
                &mut app,
                vec![egui::Event::PointerMoved(pos), click(true), click(false)],
            );
            assert_eq!(app.appearance.theme, theme);
            assert_eq!(std::fs::read_to_string(&path)?.trim(), key);
            assert_eq!(Appearance::from_path(Some(path.clone())).theme, theme);
            let style = ctx.global_style();
            assert_eq!(style.visuals.dark_mode, theme != Theme::Light);
            assert_eq!(
                style.visuals.panel_fill == egui::Color32::BLACK,
                theme == Theme::Amoled
            );
            for page in [Page::Connect, Page::Network, Page::Settings, Page::Activity] {
                app.page = page;
                let frame = render(&ctx, &mut app, vec![]);
                let painted = format!("{:?}", frame.shapes);
                assert!(!painted.contains("private-test-value"));
                if page == Page::Connect {
                    assert!(painted.contains("campus-account"));
                }
                if page == Page::Activity {
                    assert!(painted.contains("session-event"));
                }
            }
            assert_eq!(app.password.as_str(), "private-test-value");
            assert_eq!(app.settings.nic, adapter);
            assert!(app.worker.is_none());
        }
        assert_eq!(config.as_file().metadata()?.len(), 0);
        Ok(())
    }

    #[test]
    fn idle_scan_tracks_the_selected_cable_without_switching_to_wifi() -> Result<()> {
        let config = tempfile::NamedTempFile::new()?;
        let mut app = desktop(&config)?;
        let mut cable = Interface {
            name: "wired".into(),
            index: 5,
            mac: [2; 6],
            ip: [0; 4].into(),
            mask: [0; 4].into(),
            ipv6: Default::default(),
            up: false,
        };
        let wifi = Interface {
            name: "wifi".into(),
            index: 6,
            mac: [4; 6],
            up: true,
            ..cable.clone()
        };
        app.settings.nic.clone_from(&cable.name);
        app.adapters = vec![cable.clone()];
        app.error = "login failed".into();
        cable.name = "renamed".into();
        cable.up = true;
        app.update_adapters(vec![wifi.clone(), cable]);
        assert_eq!(app.settings.nic, "renamed");
        assert!(app.adapter().is_some_and(|nic| nic.up));
        app.update_adapters(vec![wifi]);
        assert!(app.adapter().is_none());
        assert_eq!(app.error, "login failed");
        Ok(())
    }

    #[test]
    fn editing_credentials_invalidates_any_loaded_password() -> Result<()> {
        let config = tempfile::NamedTempFile::new()?;
        let mut app = desktop(&config)?;
        let ctx = egui::Context::default();
        render(&ctx, &mut app, vec![]);
        app.settings.password.extend_from_slice(b"loaded");
        let password = egui::Id::unique("password");
        ctx.memory_mut(|m| m.request_focus(password));
        render(
            &ctx,
            &mut app,
            vec![egui::Event::Paste("replacement".into())],
        );
        assert!(app.settings.password.is_empty());
        assert_eq!(app.password.as_str(), "replacement");
        let state = egui::TextEdit::load_state(&ctx, password).unwrap();
        assert!(!state.undoer().has_undo(&Default::default()));
        ctx.memory_mut(|m| m.request_focus(egui::Id::unique("account")));
        render(&ctx, &mut app, vec![egui::Event::Text("other".into())]);
        assert_eq!(app.settings.username, "other");
        assert!(app.password.is_empty());
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn windows_dispatch_never_claims_an_authenticated_session() -> Result<()> {
        let config = tempfile::NamedTempFile::new()?;
        let mut app = desktop(&config)?;
        let ctx = egui::Context::default();
        app.system.selected = true;
        app.settings.password.extend_from_slice(b"saved-secret");
        let task = std::thread::spawn(|| Ok(()));
        let id = task.thread().id();
        app.system.task = Some(task);
        app.request_system();
        assert_eq!(app.system.task.as_ref().unwrap().thread().id(), id);
        let start = Instant::now();
        while app.system.task.is_some() {
            app.poll(&ctx);
            ensure!(
                start.elapsed() < Duration::from_secs(3),
                "Windows worker stalled"
            );
            std::thread::yield_now();
        }
        assert!(app.system.submitted && !app.online && app.worker.is_none());
        assert!(app.last.iter().all(|line| !line.contains("saved-secret")));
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
        for outcome in [Outcome::Ready, Outcome::Cancelled, Outcome::Restart] {
            let restart = outcome == Outcome::Restart;
            let task = std::thread::spawn(move || Ok(outcome));
            let id = task.thread().id();
            app.driver = Driver::Working(driver::Setup {
                task,
                progress: Default::default(),
                close_when_finished: false,
            });
            app.enable_driver();
            app.refresh();
            assert!(app.connect().is_err());
            assert!(matches!(&app.driver, Driver::Working(t) if t.task.thread().id() == id));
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
        #[cfg(windows)]
        {
            app.driver = Driver::Ready;
        }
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
        desktop.appearance.theme.apply(&ctx);
        #[cfg(windows)]
        {
            desktop.system.selected = true;
            let mut frame = ctx.run_ui(egui::RawInput::default(), |ui| desktop.draw(ui));
            frame.textures_delta.clear();
            let painted = format!("{:?}", frame.shapes);
            assert!(painted.contains("Reconnect via Windows"));
            assert!(!painted.contains("test-account") && !painted.contains("secret-on-screen"));
            desktop.system.selected = false;
        }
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
