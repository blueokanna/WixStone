use eframe::egui::{
    self, Align, Button, Color32, ComboBox, Frame, Layout, Margin, RichText, ScrollArea, Stroke,
    TextEdit, Ui, vec2,
};
use zeroize::Zeroize;

use super::appearance::Theme;
use super::{Desktop, Page, style};
use crate::config::Dhcp;
use crate::profile::Verification;
use crate::protocol::Mode;

fn labels(chinese: bool) -> impl Fn(&'static str, &'static str) -> &'static str {
    move |zh, en| if chinese { zh } else { en }
}

fn compact(ui: &Ui) -> bool {
    ui.ctx().content_rect().height() < 560.0
}

fn extra_space(ui: &mut Ui, points: f32) {
    if !compact(ui) {
        ui.add_space(points);
    }
}

fn card(ui: &mut Ui, content: impl FnOnce(&mut Ui)) {
    let padding = if compact(ui) {
        Margin::symmetric(12, 9)
    } else {
        Margin::symmetric(20, 14)
    };
    Frame::new()
        .fill(ui.visuals().window_fill)
        .stroke(ui.visuals().window_stroke)
        .corner_radius(16)
        .inner_margin(padding)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            content(ui);
        });
}

fn field<'a>(ui: &Ui, value: &'a mut String, hint: &'static str) -> TextEdit<'a> {
    TextEdit::singleline(value)
        .hint_text(hint)
        .desired_width(f32::INFINITY)
        .margin(Margin::symmetric(12, if compact(ui) { 7 } else { 10 }))
}

fn action(ui: &mut Ui, label: &str, color: Color32, enabled: bool) -> bool {
    let ink = if ui.visuals().dark_mode {
        Color32::BLACK
    } else {
        Color32::WHITE
    };
    let button = Button::new((
        egui::Atom::grow(),
        RichText::new(label).size(16.0).strong().color(ink),
        egui::Atom::grow(),
    ))
    .stroke(Stroke::NONE)
    .min_size(vec2(
        ui.available_width(),
        if compact(ui) { 36.0 } else { 44.0 },
    ))
    .corner_radius(10);
    ui.scope(|ui| {
        let widgets = &mut ui.visuals_mut().widgets;
        widgets.inactive.weak_bg_fill = color;
        widgets.hovered.weak_bg_fill = color.lerp_to_gamma(ink, 0.10);
        widgets.active.weak_bg_fill = color.lerp_to_gamma(ink, 0.16);
        ui.add_enabled(enabled, button).clicked()
    })
    .inner
}

fn segment(ui: &Ui, text: &str, active: bool, width: f32) -> Button<'static> {
    let v = ui.visuals();
    let color = if active {
        v.hyperlink_color
    } else {
        v.weak_text_color()
    };
    let button = Button::new(RichText::new(text).color(color))
        .min_size(vec2(width, ui.spacing().interact_size.y));
    if active {
        button.fill(v.selection.bg_fill).stroke(v.selection.stroke)
    } else {
        button
    }
}

fn title(ui: &mut Ui, text: &str) {
    ui.label(
        RichText::new(text)
            .size(20.0)
            .strong()
            .color(ui.visuals().text_color()),
    );
    ui.add_space(4.0);
}

fn hint(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(13.0).weak());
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
        let small = compact(ui);
        let margin = if small { 10 } else { 20 };
        egui::CentralPanel::no_frame()
            .frame(
                Frame::new()
                    .fill(ui.visuals().panel_fill)
                    .inner_margin(margin),
            )
            .show(ui, |ui| {
                if small {
                    ui.spacing_mut().item_spacing.y = 4.0;
                    ui.spacing_mut().interact_size.y = 30.0;
                    ui.spacing_mut().button_padding.y = 5.0;
                }
                ui.vertical_centered(|ui| {
                    let width = ui.available_width().min(540.0);
                    ui.allocate_ui_with_layout(
                        vec2(width, ui.available_height()),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.set_width(width);
                            self.header(ui);
                            extra_space(ui, 6.0);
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
        let p = self.appearance.theme.palette();
        let (status, color) = match &self.worker {
            Some(w) if w.stopping => (t("正在断开", "Stopping"), p.muted),
            Some(_) if self.online => (t("已认证", "Authenticated"), p.success),
            Some(_) if self.adapter().is_some_and(|nic| !nic.up) => {
                (t("等待网线", "No link"), p.muted)
            }
            Some(_) => (t("认证中", "Connecting"), p.accent),
            None if !self.error.is_empty() => (t("连接异常", "Error"), p.danger),
            #[cfg(windows)]
            None if self.system.task.is_some() => (t("正在请求", "Requesting"), p.accent),
            #[cfg(windows)]
            None if self.system.selected && self.system.submitted => {
                (t("请求已提交", "Requested"), p.accent)
            }
            #[cfg(windows)]
            None if self.system.selected => (t("系统管理", "Windows"), p.muted),
            None => (t("未连接", "Offline"), p.muted),
        };
        let background = if color == p.muted {
            p.surface
        } else {
            p.surface.lerp_to_gamma(color, 0.10)
        };
        ui.horizontal(|ui| {
            style::logo(ui);
            ui.label(RichText::new("WixStone").size(24.0).strong().color(p.text));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let button = style::theme_button(ui, t("切换主题", "Change theme"));
                egui::Popup::menu(&button).show(|ui| {
                    ui.set_min_width(112.0);
                    for theme in Theme::ALL {
                        if ui
                            .selectable_label(
                                self.appearance.theme == theme,
                                theme.label(self.chinese),
                            )
                            .clicked()
                        {
                            self.appearance.select(ui.ctx(), theme);
                            ui.close();
                        }
                    }
                });
                Frame::new()
                    .fill(background)
                    .corner_radius(16)
                    .inner_margin(Margin::symmetric(10, 4))
                    .show(ui, |ui| {
                        ui.label(RichText::new(status).color(color).size(14.0));
                        let (dot, _) = ui.allocate_exact_size(vec2(8.0, 8.0), egui::Sense::hover());
                        ui.painter().circle_filled(dot.center(), 3.5, color);
                    });
            });
        });
        extra_space(ui, 9.0);
        Frame::new()
            .fill(p.surface)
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
                        let label =
                            RichText::new(label).color(if active { p.accent } else { p.muted });
                        let mut button = Button::new(label)
                            .min_size(vec2(width, ui.spacing().interact_size.y))
                            .stroke(Stroke::NONE);
                        if active {
                            button = button.fill(p.tint);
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
        let p = self.appearance.theme.palette();
        ui.horizontal(|ui| {
            ui.spacing_mut().interact_size.y = 18.0;
            ui.label(t("网络接口", "Adapter"));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if let Some(nic) = self.adapter() {
                    let (text, color) = if nic.up {
                        (t("链路正常", "Link up"), p.success)
                    } else {
                        (t("未检测到链路", "Link down"), p.danger)
                    };
                    ui.label(RichText::new(text).size(13.0).color(color));
                }
            });
        });
        ui.horizontal(|ui| {
            let refresh = 80.0;
            let height = ui.spacing().interact_size.y + 2.0;
            let width = ui.available_width() - refresh - ui.spacing().item_spacing.x;
            let selected = if self.settings.nic.is_empty() {
                t("选择网卡", "Select adapter").to_owned()
            } else {
                self.settings.nic.clone()
            };
            ui.allocate_ui(vec2(width, height), |ui| {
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
                                if self.settings.nic != nic.name {
                                    self.answer.clear();
                                    self.query = None;
                                }
                                self.settings.nic.clone_from(&nic.name);
                                #[cfg(windows)]
                                {
                                    self.system.submitted = false;
                                }
                                self.error.clear();
                            }
                        }
                    });
            });
            if ui
                .add_sized([refresh, height], Button::new(t("刷新", "Refresh")))
                .clicked()
            {
                self.refresh();
            }
        });
    }

    fn login(&mut self, ui: &mut Ui) {
        let t = labels(self.chinese);
        let p = self.appearance.theme.palette();
        let running = self.worker.is_some();
        let stopping = self.worker.as_ref().is_some_and(|w| w.stopping);
        card(ui, |ui| {
            #[cfg(windows)]
            if !running {
                let busy =
                    self.system.task.is_some() || matches!(self.driver, super::Driver::Working(_));
                ui.add_enabled_ui(!busy, |ui| {
                    ui.horizontal(|ui| {
                        ui.spacing_mut().button_padding.x = 4.0;
                        let width = (ui.available_width() - ui.spacing().item_spacing.x) / 2.0;
                        for (system, text) in [
                            (false, t("WixStone 直连", "WixStone direct")),
                            (true, t("Windows 系统认证", "Windows 802.1X")),
                        ] {
                            let active = system == self.system.selected;
                            let button = segment(ui, text, active, width);
                            if ui.add(button).clicked() && !active {
                                self.system.selected = system;
                                self.system.submitted = false;
                                self.error.clear();
                                if system {
                                    self.password.zeroize();
                                    self.settings.password.zeroize();
                                }
                            }
                        }
                    });
                });
                extra_space(ui, 2.0);
                if self.system.selected {
                    self.system_action(ui);
                    return;
                }
            } else {
                title(ui, t("校园网登录", "Campus sign-in"));
            }
            #[cfg(not(windows))]
            title(ui, t("校园网登录", "Campus sign-in"));
            let enter = ui
                .add_enabled_ui(!running, |ui| {
                    self.adapter_picker(ui);
                    extra_space(ui, 6.0);
                    let account = ui.label(t("账号", "Account"));
                    let name = ui
                        .add(
                            field(
                                ui,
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
                    extra_space(ui, 6.0);
                    let password = ui.label(t("密码", "Password"));
                    let placeholder = if running {
                        t("会话结束后请重新输入", "Enter again after disconnecting")
                    } else if self.settings.password.is_empty() {
                        t("输入密码", "Enter password")
                    } else {
                        t("已加载密码，输入可替换", "Password loaded, type to replace")
                    };
                    let mut edit = field(ui, &mut self.password, placeholder)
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
            extra_space(ui, 10.0);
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
                if action(ui, label, p.danger, !stopping) {
                    worker.stop();
                    ui.ctx().request_repaint();
                }
            } else if action(ui, t("连接网络", "Connect"), p.accent, available)
                || (available && enter)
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
            extra_space(ui, 4.0);
            if !self.error.is_empty() {
                ui.colored_label(p.danger, &self.error);
            } else if self.adapter().is_none() {
                ui.colored_label(
                    p.danger,
                    t(
                        "未找到所选网卡，请检查连接并刷新。",
                        "Adapter unavailable. Check the cable and refresh.",
                    ),
                );
            } else if self.adapter().is_some_and(|nic| !nic.up) {
                hint(
                    ui,
                    if running {
                        t(
                            "请接好网线，链路恢复后将自动认证。",
                            "Connect the cable. Sign-in starts when the link is up.",
                        )
                    } else {
                        t(
                            "点击连接后，程序会等待这块网卡接入网线。",
                            "Click Connect to wait for a cable on this adapter.",
                        )
                    },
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
    fn system_action(&mut self, ui: &mut Ui) {
        let t = labels(self.chinese);
        let busy = self.system.task.is_some();
        ui.add_enabled_ui(!busy, |ui| self.adapter_picker(ui));
        ui.add_space(10.0);
        title(
            ui,
            t("使用 Windows 有线 802.1X", "Use Windows wired 802.1X"),
        );
        ui.label(t(
            "使用 Windows 已配置的以太网凭据，无需安装 Npcap。若有线自动配置服务未运行，Windows 会请求启动授权。",
            "Use the existing Windows Ethernet profile without Npcap. Windows may ask to start Wired AutoConfig.",
        ));
        ui.add_space(10.0);
        let label = if busy {
            t("正在请求…", "Requesting…")
        } else {
            t("请求系统重新连接", "Reconnect via Windows")
        };
        let wired = self.adapter().is_some_and(|nic| nic.up && nic.is_wired());
        let p = self.appearance.theme.palette();
        if action(ui, label, p.accent, wired && !busy) {
            self.request_system();
            ui.ctx().request_repaint();
        }
        ui.add_space(4.0);
        if !self.error.is_empty() {
            ui.colored_label(p.danger, &self.error);
        } else if self.system.submitted {
            hint(
                ui,
                t(
                    "已提交请求。请在 Windows 以太网设置中确认认证结果。",
                    "Request submitted. Verify the result in Windows Ethernet settings.",
                ),
            );
        } else if !wired {
            hint(
                ui,
                t(
                    "请选择物理以太网卡，插入网线后会自动检测。",
                    "Select a physical Ethernet adapter. Cable detection is automatic.",
                ),
            );
        } else {
            hint(
                ui,
                t(
                    "请先在 Windows 以太网设置中配置 802.1X。",
                    "Configure 802.1X in Windows Ethernet settings first.",
                ),
            );
        }
        ui.add_space(8.0);
        ui.separator();
        hint(
            ui,
            t(
                "学校要求锐捷或赛尔专用校验时，请切换到 WixStone 直连。",
                "For Ruijie or CERNET-specific verification, select WixStone direct.",
            ),
        );
    }

    #[cfg(windows)]
    fn driver_action(&mut self, ui: &mut Ui) {
        use super::Driver;
        use crate::platform::npcap::{Action, Source};

        let t = labels(self.chinese);
        let p = self.appearance.theme.palette();
        let (label, description) = match &self.driver {
            Driver::Needs(Action::Install(source)) => (
                t("启用 Npcap", "Enable Npcap"),
                match source {
                    Source::Official => t(
                        "官网下载，安装后点击「连接网络」。",
                        "Install from npcap.com, then click Connect.",
                    ),
                    Source::Local(_) => t(
                        "校验本地安装包，安装后手动连接。",
                        "Verify and install locally, then click Connect.",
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
            Driver::Working(setup) => {
                use crate::platform::npcap::Stage;
                let stage = setup.progress.stage();
                let label = match stage {
                    Stage::Checking => t("检查 Npcap…", "Checking Npcap…").to_owned(),
                    Stage::Downloading(percent) => {
                        format!("{}  {percent}%", t("正在下载 Npcap", "Downloading Npcap"))
                    }
                    Stage::Verifying => {
                        t("校验安装包与签名…", "Verifying installer and signature…").into()
                    }
                    Stage::Authorizing => t(
                        "请完成 Windows 授权或安装",
                        "Complete Windows approval or setup",
                    )
                    .into(),
                    Stage::Waiting => t("正在检测驱动…", "Checking the driver…").into(),
                    Stage::Cancelled => t("正在取消…", "Cancelling…").into(),
                };
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(label);
                    if stage.can_cancel() && ui.button(t("取消", "Cancel")).clicked() {
                        setup.progress.cancel();
                    }
                });
                hint(
                    ui,
                    t(
                        "驱动就绪后，请手动连接。",
                        "Click Connect when the driver is ready.",
                    ),
                );
                return;
            }
            Driver::Restart => (
                t("需要重启 Windows", "Restart Windows"),
                t(
                    "请先重启电脑，再打开 WixStone。",
                    "Restart your PC, then reopen WixStone.",
                ),
            ),
            Driver::Unavailable(reason) => {
                if action(ui, t("重新检测 Npcap", "Check Npcap again"), p.accent, true) {
                    self.refresh();
                } else {
                    ui.colored_label(p.danger, reason);
                }
                return;
            }
            Driver::Ready => return,
        };
        if action(ui, label, p.accent, matches!(self.driver, Driver::Needs(_))) {
            self.enable_driver();
            ui.ctx().request_repaint();
        }
        extra_space(ui, 4.0);
        if !self.error.is_empty() {
            ui.colored_label(p.danger, &self.error);
        }
        if compact(ui) {
            ui.spacing_mut().interact_size.y = 20.0;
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
                        ui.weak(family);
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
                            ui,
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
            if action(ui, label, ui.visuals().hyperlink_color, !pending) || (!pending && enter) {
                if let Err(error) = self.resolve() {
                    self.answer = format!("{error:#}");
                }
                ui.ctx().request_repaint();
            }
            if self.answer.is_empty() {
                hint(
                    ui,
                    t(
                        "输入域名或 IP 查看系统源地址。自定义 DNS 使用所选网卡。",
                        "Enter a host or IP to see the system source. Custom DNS uses the selected adapter.",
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
            title(ui, t("外观主题", "Appearance"));
            ui.horizontal(|ui| {
                ui.spacing_mut().button_padding.x = 4.0;
                let width = (ui.available_width() - 2.0 * ui.spacing().item_spacing.x) / 3.0;
                for theme in Theme::ALL {
                    let button = segment(
                        ui,
                        theme.label(self.chinese),
                        self.appearance.theme == theme,
                        width,
                    );
                    if ui.add(button).clicked() {
                        self.appearance.select(ui.ctx(), theme);
                    }
                }
            });
            if self.appearance.unsaved {
                hint(
                    ui,
                    t(
                        "主题仅在本次生效，请检查配置目录的写入权限。",
                        "Theme applies to this session only. Check your configuration directory permissions.",
                    ),
                );
            }
        });
        ui.add_space(6.0);
        card(ui, |ui| {
            title(ui, t("直连认证设置", "Direct authentication"));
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
                            ui,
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
                        .add(field(ui, &mut self.dns[i], hint).id_salt(hint))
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
                ui.colored_label(ui.visuals().error_fg_color, &self.error);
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
