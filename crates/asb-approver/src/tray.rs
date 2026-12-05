//! The tray icon: a StatusNotifierItem on D-Bus. Ubuntu's GNOME shows it through the AppIndicator extension
//! (on by default). Without a tray host the app still runs: notifications carry the buttons and the launcher
//! opens the window. The tray runs on its own thread and talks to the app only through messages.

use crate::app::Msg;
use async_channel::Sender;
use ksni::blocking::TrayMethods;

pub struct Tray {
    pub tx: Sender<Msg>,
    pub pending: usize,
    pub signed_in: bool,
    pub autostart: bool,
    pub update: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    Open,
    ToggleAutostart,
    CheckForUpdates,
    Quit,
}

impl Tray {
    fn send(&self, m: Msg) {
        let _ = self.tx.send_blocking(m);
    }
}

impl ksni::Tray for Tray {
    fn id(&self) -> String {
        "asb-approver".into()
    }

    fn title(&self) -> String {
        "ASB Approver".into()
    }

    fn icon_name(&self) -> String {
        if self.pending > 0 {
            "asb-approver-pending-symbolic"
        } else {
            "asb-approver-symbolic"
        }
        .into()
    }

    fn category(&self) -> ksni::Category {
        ksni::Category::Communications
    }

    fn status(&self) -> ksni::Status {
        if self.pending > 0 {
            ksni::Status::NeedsAttention
        } else {
            ksni::Status::Active
        }
    }

    fn attention_icon_name(&self) -> String {
        "asb-approver-pending-symbolic".into()
    }

    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            title: "ASB Approver".into(),
            description: self.status_line(),
            ..Default::default()
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        self.send(Msg::Tray(TrayAction::Open));
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::*;
        let mut items: Vec<ksni::MenuItem<Self>> = vec![
            StandardItem {
                label: self.status_line(),
                enabled: false,
                ..Default::default()
            }
            .into(),
            MenuItem::Separator,
            StandardItem {
                label: "Open ASB Approver".into(),
                activate: Box::new(|t: &mut Self| t.send(Msg::Tray(TrayAction::Open))),
                ..Default::default()
            }
            .into(),
            CheckmarkItem {
                label: "Start at Login".into(),
                checked: self.autostart,
                activate: Box::new(|t: &mut Self| t.send(Msg::Tray(TrayAction::ToggleAutostart))),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: match &self.update {
                    Some(v) => format!("Update Available: {v}"),
                    None => "Check for Updates…".into(),
                },
                activate: Box::new(|t: &mut Self| t.send(Msg::Tray(TrayAction::CheckForUpdates))),
                ..Default::default()
            }
            .into(),
        ];
        items.push(MenuItem::Separator);
        items.push(
            StandardItem {
                label: "Quit".into(),
                activate: Box::new(|t: &mut Self| t.send(Msg::Tray(TrayAction::Quit))),
                ..Default::default()
            }
            .into(),
        );
        items
    }

    fn watcher_online(&self) {
        self.send(Msg::TrayHost(true));
    }

    fn watcher_offline(&self, _reason: ksni::OfflineReason) -> bool {
        self.send(Msg::TrayHost(false));
        true // keep the service: the host may come back (extension turned on, shell restarted)
    }
}

impl Tray {
    fn status_line(&self) -> String {
        match (self.signed_in, self.pending) {
            (false, _) => "Not signed in".into(),
            (true, 0) => "Nothing is waiting for you".into(),
            (true, 1) => "1 request waiting".into(),
            (true, n) => format!("{n} requests waiting"),
        }
    }
}

pub type Handle = ksni::blocking::Handle<Tray>;

/// Starts the tray service. Without a tray host it waits for one (`watcher_online` reports it).
pub fn spawn(tray: Tray) -> Option<Handle> {
    tray.assume_sni_available(true).spawn().ok()
}
