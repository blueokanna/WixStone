#![forbid(unsafe_code)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::thread::{Builder, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, ensure};
use eframe::egui::{self, Color32, RichText, TextEdit, Ui};
use zeroize::{Zeroize, Zeroizing};

use crate::config::{Dhcp, Settings};
use crate::dns::Servers;
use crate::platform::{self, Interface};
use crate::profile::Verification;
use crate::protocol::Mode;
use crate::runtime;

const ACCENT: Color32 = Color32::from_rgb(66, 219, 188);
const INK: Color32 = Color32::from_rgb(12, 20, 32);
const PANEL: Color32 = Color32::from_rgb(23, 35, 51);
const MUTED: Color32 = Color32::from_rgb(157, 178, 201);
const ALERT: Color32 = Color32::from_rgb(255, 154, 137);

pub fn open(settings: Settings) -> Result<()> {
    ensure!(settings.daemon == 0, "--gui requires -b0");
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([640.0, 740.0])
            .with_min_inner_size([460.0, 500.0]),
        ..Default::default()
    };
    eframe::run_native(
        "WixStone",
        options,
        Box::new(move |cc| {
            let chinese = configure(&cc.egui_ctx);
            Ok(Box::new(Desktop::new(settings, chinese)))
        }),
    )
    .map_err(|e| anyhow!("desktop initialization failed: {e}"))
}

fn configure(ctx: &egui::Context) -> bool {
    let mut style = egui::Style {
        visuals: egui::Visuals::dark(),
        ..Default::default()
    };
    style.visuals.panel_fill = INK;
    style.visuals.extreme_bg_color = INK;
    style.visuals.selection.bg_fill = Color32::from_rgb(15, 111, 104);
    style.visuals.widgets.inactive.bg_fill = Color32::from_rgb(39, 56, 77);
    style.spacing.item_spacing = egui::vec2(10.0, 9.0);
    style.spacing.interact_size.y = 32.0;
    style.spacing.button_padding = egui::vec2(13.0, 7.0);
    style
        .text_styles
        .insert(egui::TextStyle::Body, egui::FontId::proportional(15.0));
    style
        .text_styles
        .insert(egui::TextStyle::Button, egui::FontId::proportional(15.0));
    ctx.set_style(style);
    #[cfg(windows)]
    let paths = [platform::system_dir()
        .map(|p| p.join(r"..\Fonts\msyh.ttc"))
        .unwrap_or_default()];
    #[cfg(unix)]
    let paths = [
        "/System/Library/Fonts/PingFang.ttc",
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "/usr/share/fonts/noto-cjk/NotoSansCJK-Regular.ttc",
    ];
    let Some(data) = paths.into_iter().find_map(|p| std::fs::read(p).ok()) else {
        return false;
    };
    let mut fonts = egui::FontDefinitions::default();
    fonts
        .font_data
        .insert("cjk".into(), Arc::new(egui::FontData::from_owned(data)));
    for family in fonts.families.values_mut() {
        family.push("cjk".into());
    }
    ctx.set_fonts(fonts);
    true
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
                if activity.lines.len() == 80 {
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
        match platform::interfaces() {
            Ok(list) => {
                if self.settings.nic.is_empty()
                    && let Some(nic) = list.iter().find(|i| i.up).or_else(|| list.first())
                {
                    self.settings.nic.clone_from(&nic.name);
                }
                self.adapters = list;
                self.error.clear();
            }
            Err(e) => self.error = format!("{e:#}"),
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
        if self.worker.as_ref().is_some_and(|w| w.task.is_finished())
            && let Some(worker) = self.worker.take()
        {
            self.last = std::mem::take(
                &mut worker
                    .activity
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .lines,
            );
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

    fn form(&mut self, ui: &mut Ui) {
        let tr = translate(self.chinese);
        ui.horizontal(|ui| {
            ui.label(tr("网络接口", "Adapter"));
            egui::ComboBox::from_id_salt("nic")
                .width((ui.available_width() - 102.0).max(140.0))
                .truncate()
                .selected_text(&self.settings.nic)
                .show_ui(ui, |ui| {
                    for nic in &self.adapters {
                        ui.selectable_value(&mut self.settings.nic, nic.name.clone(), &nic.name);
                    }
                });
            if ui.button(tr("刷新", "Refresh")).clicked() {
                self.refresh();
            }
        });
        if let Some(nic) = self.adapters.iter().find(|a| a.name == self.settings.nic) {
            ui.colored_label(
                MUTED,
                format!(
                    "{}    IPv4  {}    IPv6  {}",
                    if nic.up { "UP" } else { "DOWN" },
                    nic.ip,
                    nic.ipv6.summary()
                ),
            );
        }
        ui.columns(2, |cols| {
            if cols[0]
                .add(
                    TextEdit::singleline(&mut self.settings.username)
                        .hint_text(tr("账号", "Username"))
                        .desired_width(f32::INFINITY),
                )
                .changed()
            {
                self.settings.password.zeroize();
            }
            let hint = if self.settings.password.is_empty() {
                tr("密码", "Password")
            } else {
                tr("使用已载入的凭据", "Loaded credential")
            };
            let response = cols[1].add(
                TextEdit::singleline(&mut *self.password)
                    .password(true)
                    .hint_text(hint)
                    .desired_width(f32::INFINITY),
            );
            if response.changed() {
                self.settings.password.zeroize();
            }
            if let Some(mut state) = TextEdit::load_state(cols[1].ctx(), response.id) {
                state.clear_undoer();
                TextEdit::store_state(cols[1].ctx(), response.id, state);
            }
        });
        ui.horizontal_wrapped(|ui| {
            for (mode, label) in [
                (Mode::Standard, tr("标准组播", "Standard")),
                (Mode::Ruijie, tr("锐捷私有", "Ruijie")),
                (Mode::Cernet, tr("赛尔", "CERNET")),
            ] {
                ui.selectable_value(&mut self.settings.mode, mode, label);
            }
        });
        if self.settings.mode != Mode::Cernet {
            ui.horizontal_wrapped(|ui| {
                ui.label(tr("客户端校验", "Verification"));
                for (kind, label) in [
                    (Verification::Auto, tr("自动", "Auto")),
                    (Verification::V2, "V2"),
                    (Verification::V3V4, "V3 / V4"),
                ] {
                    ui.selectable_value(&mut self.settings.verification, kind, label);
                }
                ui.checkbox(&mut self.settings.wired, tr("有线 1X", "Wired 1X"));
            });
            ui.add(
                TextEdit::singleline(&mut self.data)
                    .hint_text(tr(
                        "认证数据路径 · MPF 或 8021x.exe",
                        "Profile path · MPF or 8021x.exe",
                    ))
                    .desired_width(f32::INFINITY),
            );
        } else {
            self.settings.verification = Verification::Auto;
            self.settings.wired = false;
        }
        ui.horizontal_wrapped(|ui| {
            ui.label("DHCP");
            for (mode, label) in [
                (Dhcp::Off, tr("系统管理", "System")),
                (Dhcp::Reauthenticate, tr("二次认证", "Reauthenticate")),
                (Dhcp::After, tr("认证后", "After")),
                (Dhcp::Before, tr("认证前", "Before")),
            ] {
                ui.selectable_value(&mut self.settings.dhcp, mode, label);
            }
        });
    }
}

fn translate(chinese: bool) -> impl Fn(&'static str, &'static str) -> &'static str {
    move |zh, en| if chinese { zh } else { en }
}

fn card(ui: &mut Ui, contents: impl FnOnce(&mut Ui)) {
    egui::Frame::new()
        .fill(PANEL)
        .inner_margin(16)
        .corner_radius(12)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            contents(ui);
        });
}

impl eframe::App for Desktop {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.draw(ctx);
    }
}

impl Desktop {
    fn draw(&mut self, ctx: &egui::Context) {
        self.poll(ctx);
        let tr = translate(self.chinese);
        let running = self.worker.is_some();
        let stopping = self.worker.as_ref().is_some_and(|w| w.stopping);
        let (online, logs) = match &self.worker {
            Some(w) => {
                let mut activity = w.activity.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(nic) = activity.interface.take()
                    && let Some(selected) = self
                        .adapters
                        .iter_mut()
                        .find(|i| i.index == nic.index && i.mac == nic.mac)
                {
                    self.settings.nic.clone_from(&nic.name);
                    *selected = nic;
                }
                (activity.online, activity.lines.clone())
            }
            None => (false, self.last.clone()),
        };
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(INK).inner_margin(20))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("WixStone").size(28.0).strong().color(ACCENT));
                    ui.colored_label(MUTED, "802.1X");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let status = if stopping {
                            tr("正在注销", "Disconnecting")
                        } else if online {
                            tr("已认证", "Authenticated")
                        } else if running {
                            tr("认证中", "Connecting")
                        } else {
                            tr("未连接", "Disconnected")
                        };
                        ui.colored_label(
                            if online { ACCENT } else { MUTED },
                            format!("●  {status}"),
                        );
                    });
                });
                ui.add_space(6.0);
                egui::ScrollArea::vertical().show(ui, |ui| {
                    card(ui, |ui| {
                        ui.add_enabled_ui(!running, |ui| self.form(ui));
                        if !self.error.is_empty() {
                            ui.colored_label(ALERT, &self.error);
                        }
                        let text = if running {
                            tr("断开连接", "Disconnect")
                        } else {
                            tr("连接网络", "Connect")
                        };
                        let button = egui::Button::new(RichText::new(text).strong().color(INK))
                            .fill(if running { ALERT } else { ACCENT })
                            .min_size(egui::vec2(ui.available_width(), 39.0));
                        if ui.add_enabled(!stopping, button).clicked() {
                            if let Some(w) = &mut self.worker {
                                w.stop();
                            } else if let Err(e) = self.connect() {
                                self.error = format!("{e:#}");
                            }
                        }
                    });
                    card(ui, |ui| {
                        ui.strong(tr("DNS 解析", "DNS lookup"));
                        ui.add_enabled_ui(!running && self.query.is_none(), |ui| {
                            ui.columns(2, |cols| {
                                for (i, col) in cols.iter_mut().enumerate() {
                                    let hint = if i == 0 { "IPv4 DNS" } else { "IPv6 DNS" };
                                    if col
                                        .add(
                                            TextEdit::singleline(&mut self.dns[i])
                                                .hint_text(hint)
                                                .desired_width(f32::INFINITY),
                                        )
                                        .changed()
                                    {
                                        self.answer.clear();
                                    }
                                }
                            });
                        });
                        ui.horizontal(|ui| {
                            let input = ui.add_enabled(
                                self.query.is_none(),
                                TextEdit::singleline(&mut self.host)
                                    .hint_text(tr(
                                        "域名 · DNS 留空时使用系统解析",
                                        "Host · blank DNS uses system resolver",
                                    ))
                                    .desired_width(ui.available_width() - 100.0),
                            );
                            if input.changed() {
                                self.answer.clear();
                            }
                            let enter =
                                input.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                            if self.query.is_some() {
                                ui.spinner();
                            } else if (ui.button(tr("查询", "Resolve")).clicked() || enter)
                                && let Err(e) = self.resolve()
                            {
                                self.answer = format!("{e:#}");
                            }
                        });
                        if !self.answer.is_empty() {
                            ui.monospace(&self.answer);
                        }
                    });
                    if !logs.is_empty() {
                        card(ui, |ui| {
                            ui.strong(tr("会话日志", "Session activity"));
                            egui::ScrollArea::vertical()
                                .id_salt("activity")
                                .max_height(140.0)
                                .stick_to_bottom(true)
                                .show(ui, |ui| {
                                    for line in logs {
                                        ui.colored_label(MUTED, line);
                                    }
                                });
                        });
                    }
                });
            });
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
