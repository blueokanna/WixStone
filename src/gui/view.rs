use eframe::egui::{
    self, Align, Button, Color32, ComboBox, Frame, Layout, Margin, RichText, ScrollArea, Stroke,
    TextEdit, Ui, vec2,
};
use zeroize::Zeroize;

use super::style::{self, ALERT, BLUE, BORDER, GREEN, INK, MUTED, PAPER, TINT};
use super::{Desktop, Page};
use crate::config::Dhcp;
use crate::profile::Verification;
use crate::protocol::Mode;

fn labels(chinese: bool) -> impl Fn(&'static str, &'static str) -> &'static str {
    move |zh, en| if chinese { zh } else { en }
}

fn card(ui: &mut Ui, content: impl FnOnce(&mut Ui)) {
    Frame::new()
        .fill(Color32::WHITE)
        .stroke(Stroke::new(1.0, BORDER))
        .corner_radius(16)
        .inner_margin(20)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            content(ui);
        });
}

fn field<'a>(value: &'a mut String, hint: &'static str) -> TextEdit<'a> {
    TextEdit::singleline(value)
        .hint_text(hint)
        .desired_width(f32::INFINITY)
        .margin(Margin::symmetric(12, 10))
}

fn action(ui: &mut Ui, label: &str, color: Color32, enabled: bool) -> bool {
    let button = Button::new((
        egui::Atom::grow(),
        RichText::new(label)
            .size(16.0)
            .strong()
            .color(Color32::WHITE),
        egui::Atom::grow(),
    ))
    .fill(color)
    .stroke(Stroke::NONE)
    .min_size(vec2(ui.available_width(), 44.0))
    .corner_radius(10);
    ui.add_enabled(enabled, button).clicked()
}

fn title(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(20.0).strong().color(INK));
    ui.add_space(4.0);
}

fn hint(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(13.0).color(MUTED));
}

impl eframe::App for Desktop {
    fn logic(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        self.poll(ctx);
    }

    fn ui(&mut self, ui: &mut Ui, _: &mut eframe::Frame) {
        self.draw(ui);
    }
}

impl Desktop {
    pub(super) fn draw(&mut self, ui: &mut Ui) {
        egui::CentralPanel::no_frame()
            .frame(Frame::new().fill(PAPER).inner_margin(20))
            .show(ui, |ui| {
                ui.vertical_centered(|ui| {
                    let width = ui.available_width().min(540.0);
                    ui.allocate_ui_with_layout(
                        vec2(width, ui.available_height()),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.set_width(width);
                            self.header(ui);
                            ui.add_space(6.0);
                            ScrollArea::vertical()
                                .id_salt(self.page)
                                .auto_shrink([false, false])
                                .show(ui, |ui| match self.page {
                                    Page::Connect => self.login(ui),
                                    Page::Network => self.network(ui),
                                    Page::Settings => self.settings_page(ui),
                                    Page::Activity => self.activity(ui),
                                });
                        },
                    );
                });
            });
    }

    fn header(&mut self, ui: &mut Ui) {
        let t = labels(self.chinese);
        let (status, color, background) = match &self.worker {
            Some(w) if w.stopping => (t("正在断开", "Stopping"), MUTED, Color32::WHITE),
            Some(_) if self.online => (
                t("已认证", "Authenticated"),
                GREEN,
                Color32::from_rgb(218, 246, 235),
            ),
            Some(_) => (t("认证中", "Connecting"), BLUE, TINT),
            None if !self.error.is_empty() => (t("连接异常", "Error"), ALERT, Color32::WHITE),
            None => (t("未连接", "Offline"), MUTED, Color32::WHITE),
        };
        ui.horizontal(|ui| {
            style::logo(ui);
            ui.label(RichText::new("WixStone").size(25.0).strong());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                Frame::new()
                    .fill(background)
                    .corner_radius(16)
                    .inner_margin(Margin::symmetric(12, 6))
                    .show(ui, |ui| {
                        ui.label(RichText::new(status).color(color).size(14.0));
                        let (dot, _) = ui.allocate_exact_size(vec2(8.0, 8.0), egui::Sense::hover());
                        ui.painter().circle_filled(dot.center(), 3.5, color);
                    });
            });
        });
        ui.add_space(9.0);
        Frame::new()
            .fill(Color32::WHITE)
            .corner_radius(12)
            .inner_margin(4)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    ui.spacing_mut().button_padding.x = 4.0;
                    let width = (ui.available_width() - 12.0) / 4.0;
                    for (page, label) in [
                        (Page::Connect, t("连接", "Connect")),
                        (Page::Network, t("网络", "Network")),
                        (Page::Settings, t("设置", "Settings")),
                        (Page::Activity, t("日志", "Log")),
                    ] {
                        let active = self.page == page;
                        let label = RichText::new(label).color(if active { BLUE } else { MUTED });
                        let mut button = Button::new(label)
                            .min_size(vec2(width, 36.0))
                            .stroke(Stroke::NONE);
                        if active {
                            button = button.fill(TINT);
                        }
                        if ui.add(button).clicked() {
                            self.page = page;
                        }
                    }
                });
            });
    }

    fn adapter_picker(&mut self, ui: &mut Ui) {
        let t = labels(self.chinese);
        ui.horizontal(|ui| {
            ui.spacing_mut().interact_size.y = 18.0;
            ui.label(t("网络接口", "Adapter"));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if let Some(nic) = self.adapter() {
                    let (text, color) = if nic.up {
                        (t("链路正常", "Link up"), GREEN)
                    } else {
                        (t("未检测到链路", "Link down"), ALERT)
                    };
                    ui.label(RichText::new(text).size(13.0).color(color));
                }
            });
        });
        ui.horizontal(|ui| {
            let refresh = 80.0;
            let width = ui.available_width() - refresh - ui.spacing().item_spacing.x;
            let selected = if self.settings.nic.is_empty() {
                t("选择网卡", "Select adapter").to_owned()
            } else {
                self.settings.nic.clone()
            };
            ui.allocate_ui(vec2(width, 38.0), |ui| {
                ComboBox::from_id_salt("adapter")
                    .width(width)
                    .truncate()
                    .selected_text(selected)
                    .show_ui(ui, |ui| {
                        for nic in &self.adapters {
                            if ui
                                .selectable_label(self.settings.nic == nic.name, &nic.name)
                                .clicked()
                            {
                                self.settings.nic.clone_from(&nic.name);
                                self.error.clear();
                            }
                        }
                    });
            });
            if ui
                .add_sized([refresh, 38.0], Button::new(t("刷新", "Refresh")))
                .clicked()
            {
                self.refresh();
            }
        });
    }

    fn login(&mut self, ui: &mut Ui) {
        let t = labels(self.chinese);
        let running = self.worker.is_some();
        let stopping = self.worker.as_ref().is_some_and(|w| w.stopping);
        card(ui, |ui| {
            title(ui, t("校园网登录", "Campus sign-in"));
            let enter = ui
                .add_enabled_ui(!running, |ui| {
                    self.adapter_picker(ui);
                    ui.add_space(6.0);
                    let account = ui.label(t("账号", "Account"));
                    let name = ui
                        .add(
                            field(
                                &mut self.settings.username,
                                t("校园网账号", "Campus account"),
                            )
                            .id(egui::Id::unique("account")),
                        )
                        .labelled_by(account.id);
                    if name.changed() {
                        self.error.clear();
                        self.password.zeroize();
                        self.settings.password.zeroize();
                    }
                    ui.add_space(6.0);
                    let password = ui.label(t("密码", "Password"));
                    let placeholder = if running {
                        t("会话结束后请重新输入", "Enter again after disconnecting")
                    } else if self.settings.password.is_empty() {
                        t("输入密码", "Enter password")
                    } else {
                        t("已加载密码，输入可替换", "Password loaded, type to replace")
                    };
                    let mut edit = field(&mut self.password, placeholder)
                        .id(egui::Id::unique("password"))
                        .password(true)
                        .show(ui);
                    edit.state.clear_undoer();
                    let entry = edit.response.response.labelled_by(password.id);
                    if entry.changed() {
                        self.error.clear();
                        self.settings.password.zeroize();
                    }
                    let enter = ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if name.lost_focus() && enter {
                        entry.request_focus();
                    }
                    entry.lost_focus() && enter
                })
                .inner;
            ui.add_space(12.0);
            #[cfg(windows)]
            if !running && !matches!(self.driver, super::Driver::Ready) {
                self.driver_action(ui);
                return;
            }
            let available = self.adapter().is_some();
            if let Some(worker) = &mut self.worker {
                let label = if stopping {
                    t("正在断开…", "Disconnecting…")
                } else if self.online {
                    t("断开连接", "Disconnect")
                } else {
                    t("取消连接", "Cancel")
                };
                if action(ui, label, ALERT, !stopping) {
                    worker.stop();
                    ui.ctx().request_repaint();
                }
            } else if action(ui, t("连接网络", "Connect"), BLUE, available) || (available && enter)
            {
                if self.settings.username.is_empty() {
                    self.error = t("请输入校园网账号。", "Enter your campus account.").into();
                    ui.memory_mut(|m| m.request_focus(egui::Id::unique("account")));
                } else if self.password.is_empty() && self.settings.password.is_empty() {
                    self.error = t("请输入密码。", "Enter your password.").into();
                    ui.memory_mut(|m| m.request_focus(egui::Id::unique("password")));
                } else if let Err(error) = self.connect() {
                    self.error = format!("{error:#}");
                }
                ui.ctx().request_repaint();
            }
            ui.add_space(4.0);
            if !self.error.is_empty() {
                ui.colored_label(ALERT, &self.error);
            } else if self.adapter().is_none() {
                ui.colored_label(
                    ALERT,
                    t(
                        "未找到所选网卡，请检查连接并刷新。",
                        "Adapter unavailable. Check the cable and refresh.",
                    ),
                );
            } else if running {
                hint(
                    ui,
                    t(
                        "请在日志页查看本次认证详情。",
                        "See the log for authentication details.",
                    ),
                );
            } else {
                hint(
                    ui,
                    t(
                        "本次输入的密码不会保存到磁盘。",
                        "Passwords entered here are never saved to disk.",
                    ),
                );
            }
        });
    }

    #[cfg(windows)]
    fn driver_action(&mut self, ui: &mut Ui) {
        use super::Driver;
        use crate::platform::npcap::{Action, Source};

        let t = labels(self.chinese);
        let (label, description) = match &self.driver {
            Driver::Needs(Action::Install(source)) => (
                t("启用 Npcap", "Enable Npcap"),
                match source {
                    Source::Official => t(
                        "从官网下载，按提示完成安装。",
                        "Download from npcap.com and run setup.",
                    ),
                    Source::Local(_) => t(
                        "校验并运行本地官方安装包。",
                        "Verify and run the local installer.",
                    ),
                    Source::Oem => t(
                        "授权后安装内置的 Npcap OEM。",
                        "Authorize the bundled Npcap OEM installer.",
                    ),
                },
            ),
            Driver::Needs(Action::Start) => (
                t("启动 Npcap", "Start Npcap"),
                t(
                    "驱动已安装，确认 Windows 授权即可启动。",
                    "Approve the Windows prompt to start the installed driver.",
                ),
            ),
            Driver::Working(_) => (
                t("正在启用 Npcap…", "Enabling Npcap…"),
                t(
                    "请留意 Windows 提示，完成后会自动刷新。",
                    "Watch for Windows prompts. This page will refresh automatically.",
                ),
            ),
            Driver::Restart => (
                t("需要重启 Windows", "Restart Windows"),
                t(
                    "请先重启电脑，再打开 WixStone。",
                    "Restart your PC, then reopen WixStone.",
                ),
            ),
            Driver::Unavailable(reason) => {
                if action(ui, t("重新检测 Npcap", "Check Npcap again"), BLUE, true) {
                    self.refresh();
                } else {
                    ui.colored_label(ALERT, reason);
                }
                return;
            }
            Driver::Ready => return,
        };
        if action(ui, label, BLUE, matches!(self.driver, Driver::Needs(_))) {
            self.enable_driver();
            ui.ctx().request_repaint();
        }
        ui.add_space(4.0);
        if !self.error.is_empty() {
            ui.colored_label(ALERT, &self.error);
        }
        ui.horizontal_wrapped(|ui| {
            hint(ui, description);
            if matches!(self.driver, Driver::Needs(Action::Install(_))) {
                ui.hyperlink_to(
                    t("官网与许可", "Site and license"),
                    "https://npcap.com/#download",
                );
            }
        });
    }

    fn network(&mut self, ui: &mut Ui) {
        let t = labels(self.chinese);
        card(ui, |ui| {
            title(ui, t("接口地址", "Interface addresses"));
            if let Some(nic) = self.adapter() {
                ui.label(&nic.name);
                let missing = t("尚未分配", "Unassigned");
                let ipv4 = if nic.ip.is_unspecified() {
                    missing.to_owned()
                } else {
                    nic.ip.to_string()
                };
                let ipv6 = [nic.ipv6.unicast, nic.ipv6.link, nic.ipv6.private_link]
                    .into_iter()
                    .flatten()
                    .map(|ip| ip.to_string())
                    .collect::<Vec<_>>()
                    .join("\n");
                for (family, value) in [
                    ("IPv4", ipv4.as_str()),
                    ("IPv6", if ipv6.is_empty() { missing } else { &ipv6 }),
                ] {
                    ui.horizontal_top(|ui| {
                        ui.colored_label(MUTED, family);
                        ui.add(
                            egui::Label::new(RichText::new(value).monospace())
                                .wrap()
                                .selectable(true),
                        );
                    });
                }
            } else {
                hint(
                    ui,
                    t(
                        "请先在连接页选择网卡。",
                        "Select an adapter on the Connect tab.",
                    ),
                );
            }
        });
        ui.add_space(6.0);
        card(ui, |ui| {
            title(ui, t("DNS 查询", "DNS lookup"));
            let pending = self.query.is_some();
            let enter = ui
                .add_enabled_ui(!pending, |ui| {
                    let input = ui.add(
                        field(
                            &mut self.host,
                            t("域名或 IP 地址", "Hostname or IP address"),
                        )
                        .id_salt("host"),
                    );
                    if input.changed() {
                        self.answer.clear();
                    }
                    input.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
                })
                .inner;
            let label = if pending {
                t("查询中…", "Resolving…")
            } else {
                t("查询地址", "Resolve")
            };
            if action(ui, label, BLUE, !pending) || (!pending && enter) {
                if let Err(error) = self.resolve() {
                    self.answer = format!("{error:#}");
                }
                ui.ctx().request_repaint();
            }
            if self.answer.is_empty() {
                hint(
                    ui,
                    t(
                        "无需登录即可查询。可在设置页指定 DNS 服务器。",
                        "No sign-in required. Configure DNS in Settings.",
                    ),
                );
            } else {
                ui.add(egui::Label::new(&self.answer).selectable(true).wrap());
            }
        });
    }

    fn settings_page(&mut self, ui: &mut Ui) {
        let t = labels(self.chinese);
        card(ui, |ui| {
            title(ui, t("认证设置", "Authentication"));
            if self.worker.is_some() {
                hint(
                    ui,
                    t("断开连接后可修改设置。", "Disconnect to change settings."),
                );
            }
            ui.add_enabled_ui(self.worker.is_none(), |ui| {
                ui.label(t("发现方式", "Discovery"));
                let modes = [
                    (
                        Mode::Standard,
                        t("标准组播（自动识别赛尔）", "Standard multicast"),
                    ),
                    (Mode::Ruijie, t("锐捷私有组播", "Ruijie multicast")),
                    (Mode::Cernet, t("赛尔", "CERNET")),
                ];
                choice(ui, "mode", &mut self.settings.mode, &modes);
                let cernet = self.settings.mode == Mode::Cernet;
                if !cernet {
                    ui.checkbox(
                        &mut self.settings.wired,
                        t("使用有线 1X 上网服务", "Use wired 1X service"),
                    );
                    ui.label(t("认证数据（可选）", "Client data (optional)"));
                    ui.add(
                        field(
                            &mut self.data,
                            t("MPF、8021x.exe 或目录路径", "MPF, 8021x.exe or directory"),
                        )
                        .id_salt("profile"),
                    );
                    if self.settings.verification == Verification::Auto {
                        hint(
                            ui,
                            t(
                                "根据认证数据自动选择校验方式。",
                                "Verification follows the available client data.",
                            ),
                        );
                    } else {
                        hint(
                            ui,
                            t(
                                "校验方式已由启动参数或配置文件指定。",
                                "Verification is pinned by the configuration or command line.",
                            ),
                        );
                    }
                }
                ui.label(t("IPv4 地址管理", "IPv4 addressing"));
                choice(
                    ui,
                    "dhcp",
                    &mut self.settings.dhcp,
                    &[
                        (Dhcp::Off, t("由系统管理", "Managed by the OS")),
                        (
                            Dhcp::Reauthenticate,
                            t("续租后再次认证", "Renew and reauthenticate"),
                        ),
                        (Dhcp::After, t("认证后续租", "Renew after sign-in")),
                        (Dhcp::Before, t("认证前续租", "Renew before sign-in")),
                    ],
                );
            });
        });
        ui.add_space(6.0);
        card(ui, |ui| {
            title(ui, t("DNS 服务器", "DNS servers"));
            ui.add_enabled_ui(self.worker.is_none() && self.query.is_none(), |ui| {
                for (i, hint) in ["IPv4 DNS", "IPv6 DNS"].into_iter().enumerate() {
                    if ui
                        .add(field(&mut self.dns[i], hint).id_salt(hint))
                        .changed()
                    {
                        self.answer.clear();
                    }
                }
            });
            hint(
                ui,
                t(
                    "留空使用系统解析器，修改仅对 WixStone 生效。",
                    "Leave blank to use system DNS. Changes apply only to WixStone.",
                ),
            );
        });
    }

    fn activity(&self, ui: &mut Ui) {
        let t = labels(self.chinese);
        card(ui, |ui| {
            title(ui, t("会话日志", "Session log"));
            if self.last.is_empty() && self.error.is_empty() {
                hint(
                    ui,
                    t(
                        "连接后将在此显示校验方式与认证进度。",
                        "Verification and session events appear here when you connect.",
                    ),
                );
            }
            if !self.error.is_empty() {
                ui.colored_label(ALERT, &self.error);
            }
            for line in self.last.iter().rev() {
                ui.add(
                    egui::Label::new(RichText::new(line).monospace())
                        .selectable(true)
                        .wrap(),
                );
            }
        });
    }
}

fn choice<T: Copy + PartialEq>(ui: &mut Ui, id: &str, value: &mut T, options: &[(T, &str)]) {
    let selected = options
        .iter()
        .find(|(v, _)| v == value)
        .map_or("", |(_, label)| *label);
    ComboBox::from_id_salt(id)
        .width(ui.available_width())
        .truncate()
        .selected_text(selected)
        .show_ui(ui, |ui| {
            for &(option, label) in options {
                ui.selectable_value(value, option, label);
            }
        });
}
