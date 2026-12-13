use super::{Builder, Desktop, Duration, JoinHandle, Result, egui};
use crate::platform::npcap::{self, Action, Outcome};

pub(super) enum Driver {
    Ready,
    Needs(Action),
    Working(JoinHandle<Result<Outcome>>),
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
    pub(super) fn enable_driver(&mut self) {
        let Driver::Needs(action) = &self.driver else {
            return;
        };
        if self.worker.is_some() {
            return;
        }
        self.error.clear();
        let action = action.clone();
        match Builder::new()
            .name("npcap-setup".into())
            .spawn(move || action.run())
        {
            Ok(task) => self.driver = Driver::Working(task),
            Err(error) => self.error = error.to_string(),
        }
    }

    pub(super) fn poll_driver(&mut self, ctx: &egui::Context) {
        let Driver::Working(task) = &self.driver else {
            return;
        };
        if !task.is_finished() {
            ctx.request_repaint_after(Duration::from_millis(200));
            return;
        }
        let Driver::Working(task) = std::mem::replace(&mut self.driver, Driver::Ready) else {
            unreachable!()
        };
        self.refresh();
        match task
            .join()
            .unwrap_or_else(|_| Err(anyhow::anyhow!("Npcap setup thread stopped unexpectedly")))
        {
            Ok(Outcome::Restart) => self.driver = Driver::Restart,
            Ok(Outcome::Cancelled | Outcome::Ready) => {}
            Err(error) => {
                self.last.push_back(format!("{error:#}"));
                if self.last.len() > super::HISTORY_LIMIT {
                    self.last.pop_front();
                }
                self.error = if self.chinese {
                    "未能启用 Npcap，请查看日志或使用离线安装包。"
                } else {
                    "Npcap setup failed. See the log or use the offline installer."
                }
                .into();
            }
        }
        ctx.request_repaint();
    }
}
