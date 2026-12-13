use super::{Arc, Builder, Desktop, Duration, JoinHandle, Result, egui};
use crate::platform::npcap::{self, Action, INSTALLER, Outcome, Progress, Stage};

#[derive(Default)]
pub(super) struct SystemLan {
    pub selected: bool,
    pub task: Option<JoinHandle<Result<()>>>,
    pub submitted: bool,
}

pub(super) struct Setup {
    pub task: JoinHandle<Result<Outcome>>,
    pub progress: Arc<Progress>,
    pub close_when_finished: bool,
}

pub(super) enum Driver {
    Ready,
    Needs(Action),
    Working(Setup),
    Restart,
    Unavailable(String),
}

impl Driver {
    pub(super) fn detect() -> Self {
        match npcap::required_action() {
            Ok(None) => Self::Ready,
            Ok(Some(action)) => Self::Needs(action),
            Err(error) => Self::Unavailable(format!("{error:#}")),
        }
    }
}

impl Desktop {
    pub(super) fn request_system(&mut self) {
        if !self.system.selected
            || self.worker.is_some()
            || self.system.task.is_some()
            || matches!(self.driver, Driver::Working(_))
        {
            return;
        }
        let Some(nic) = self.adapter().cloned() else {
            return;
        };
        self.error.clear();
        self.system.submitted = false;
        crate::platform::set_interrupted(false);
        match Builder::new()
            .name("windows-lan".into())
            .spawn(move || crate::runtime::system_lan(nic))
        {
            Ok(task) => self.system.task = Some(task),
            Err(error) => self.error = error.to_string(),
        }
    }

    pub(super) fn poll_system(&mut self, ctx: &egui::Context) {
        let Some(task) = &self.system.task else {
            return;
        };
        if !task.is_finished() {
            ctx.request_repaint_after(Duration::from_millis(200));
            return;
        }
        let task = self.system.task.take().unwrap();
        self.refresh();
        let line = match task.join() {
            Ok(Ok(())) => {
                self.system.submitted = true;
                format!(
                    "Windows wired reconnect requested on {}. Check 802.1X status in Windows.",
                    self.settings.nic
                )
            }
            result => {
                self.error = if self.chinese {
                    "请检查 Windows 有线自动配置服务和以太网 802.1X 设置，详情见日志。"
                } else {
                    "Check Wired AutoConfig and the Windows Ethernet 802.1X profile. See the log."
                }
                .into();
                match result {
                    Ok(Err(error)) => format!("{error:#}"),
                    _ => "Windows wired request worker exited unexpectedly".into(),
                }
            }
        };
        self.log_event(line);
        ctx.request_repaint();
    }

    fn log_event(&mut self, line: String) {
        self.last.push_back(line);
        self.last
            .drain(..self.last.len().saturating_sub(super::HISTORY_LIMIT));
    }

    pub(super) fn enable_driver(&mut self) {
        let Driver::Needs(action) = &self.driver else {
            return;
        };
        if self.worker.is_some() || self.system.selected || self.system.task.is_some() {
            return;
        }
        self.error.clear();
        let action = action.clone();
        let progress = Arc::new(Progress::default());
        let report = progress.clone();
        match Builder::new()
            .name("npcap-setup".into())
            .spawn(move || action.run(&report))
        {
            Ok(task) => {
                self.driver = Driver::Working(Setup {
                    task,
                    progress,
                    close_when_finished: false,
                })
            }
            Err(error) => self.error = error.to_string(),
        }
    }

    pub(super) fn poll_driver(&mut self, ctx: &egui::Context) {
        let Driver::Working(setup) = &mut self.driver else {
            return;
        };
        if !setup.task.is_finished() {
            if ctx.input(|input| input.viewport().close_requested()) {
                setup.progress.cancel();
                setup.close_when_finished = true;
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            }
            ctx.request_repaint_after(Duration::from_millis(120));
            return;
        }
        if setup.close_when_finished {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        let Driver::Working(Setup { task, progress, .. }) =
            std::mem::replace(&mut self.driver, Driver::Ready)
        else {
            unreachable!()
        };
        self.refresh();
        match task
            .join()
            .unwrap_or_else(|_| Err(anyhow::anyhow!("Npcap setup thread stopped unexpectedly")))
        {
            Ok(Outcome::Restart) => self.driver = Driver::Restart,
            Ok(Outcome::Cancelled) => self.log_event(if self.chinese {
                "已取消启用 Npcap。".into()
            } else {
                "Npcap setup cancelled.".into()
            }),
            Ok(Outcome::Ready) => {}
            Err(error) => {
                self.log_event(format!("{error:#}"));
                self.error = match (progress.stage(), self.chinese) {
                    (Stage::Downloading(_), true) => format!("下载失败。如需离线安装，请将官方 {INSTALLER} 放到 WixStone.exe 旁，刷新后重试。"),
                    (Stage::Downloading(_), false) => format!("Download failed. For offline setup, place the official {INSTALLER} beside WixStone.exe, refresh and retry."),
                    (Stage::Verifying, true) => "安装包校验失败，已停止安装。请检查官方安装包和系统证书，详情见日志。".into(),
                    (Stage::Verifying, false) => "Installer verification failed. Check the official package and Windows certificates. See the log for details.".into(),
                    (_, true) => "未能启用 Npcap，请查看日志并重新检测。".into(),
                    (_, false) => "Npcap setup failed. Check the log and refresh.".into(),
                };
            }
        }
        ctx.request_repaint();
    }
}
