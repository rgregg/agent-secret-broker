//! The tray icon: a StatusNotifierItem on D-Bus. Ubuntu's GNOME shows it through the AppIndicator extension
//! (on by default). Without a tray host the app still runs: notifications carry the buttons and the launcher
//! opens the window. The tray runs on its own thread and talks to the app only through messages.
//!
//! Clicks: KDE Plasma calls `Activate` on a left click (we say `ItemIsMenu` is false), which opens the window.
//! GNOME's AppIndicator extension ignores `ItemIsMenu`: a single left click always opens the menu (after the
//! double-click interval), and only a double click calls `Activate`. No property changes that, so on GNOME the
//! menu's first item is "Open ASB Approver". Either way the host hands over an XDG activation token with the
//! click; without it Wayland won't raise or focus the window, so every tray action carries it to the app.

use crate::app::Msg;
use asb_approver_core::text;
use async_channel::Sender;
use ksni::blocking::TrayMethods;

pub struct Tray {
    pub tx: Sender<Msg>,
    pub pending: usize,
    pub signed_in: bool,
    pub autostart: bool,
    pub update: Option<String>,
    /// Whether the broker's web page is known (`App::web_url`); "Open Broker" is left out otherwise.
    pub open_broker: bool,
    /// YOLO mode's line while the broker reports it on (`App::yolo_line`): shown first, with "Turn YOLO Mode Off".
    pub yolo: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    Open,
    OpenBroker,
    YoloOff,
    ToggleAutostart,
    CheckForUpdates,
    Quit,
}

impl Tray {
    fn send(&self, m: Msg) {
        let _ = self.tx.send_blocking(m);
    }

    /// Sends a click's action to the app, with the host's activation token for raising the window.
    fn act(&self, action: TrayAction) {
        self.send(Msg::Tray(action, activation_token()));
    }
}

/// The XDG activation token for the click being handled, if the host sent one. GNOME sends it before the click;
/// KDE may send it just after, so wait a moment once (ksni's advice).
fn activation_token() -> Option<String> {
    ksni::current_xdg_activation_token().or_else(|| {
        std::thread::sleep(std::time::Duration::from_millis(1));
        ksni::current_xdg_activation_token()
    })
}

impl ksni::Tray for Tray {
    /// Left click calls `activate` (KDE). GNOME ignores this and shows the menu; see the module docs.
    const MENU_ON_ACTIVATE: bool = false;

    fn id(&self) -> String {
        "asb-approver".into()
    }

    fn title(&self) -> String {
        "ASB Approver".into()
    }

    fn icon_name(&self) -> String {
        if self.pending > 0 || self.yolo.is_some() {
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
        if self.pending > 0 || self.yolo.is_some() {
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
        self.act(TrayAction::Open);
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::*;
        let mut items: Vec<ksni::MenuItem<Self>> = vec![
            // First, so a left click on GNOME (which always opens this menu) is one more click from the window.
            StandardItem {
                label: "Open ASB Approver".into(),
                activate: Box::new(|t: &mut Self| t.act(TrayAction::Open)),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: self.status_line(),
                enabled: false,
                ..Default::default()
            }
            .into(),
        ];
        if let Some(line) = &self.yolo {
            items.push(
                StandardItem {
                    label: line.clone(),
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
            items.push(
                StandardItem {
                    label: text::YOLO_OFF_MENU.into(),
                    activate: Box::new(|t: &mut Self| t.act(TrayAction::YoloOff)),
                    ..Default::default()
                }
                .into(),
            );
        }
        // Whether or not anything is waiting: the broker's web page has more than the pending list.
        if self.open_broker {
            items.push(
                StandardItem {
                    label: text::OPEN_BROKER_MENU.into(),
                    activate: Box::new(|t: &mut Self| t.act(TrayAction::OpenBroker)),
                    ..Default::default()
                }
                .into(),
            );
        }
        items.extend([
            MenuItem::Separator,
            CheckmarkItem {
                label: "Start at Login".into(),
                checked: self.autostart,
                activate: Box::new(|t: &mut Self| t.act(TrayAction::ToggleAutostart)),
                ..Default::default()
            }
            .into(),
            StandardItem {
                label: match &self.update {
                    Some(v) => format!("Update Available: {v}"),
                    None => "Check for Updates…".into(),
                },
                activate: Box::new(|t: &mut Self| t.act(TrayAction::CheckForUpdates)),
                ..Default::default()
            }
            .into(),
        ]);
        items.push(MenuItem::Separator);
        items.push(
            StandardItem {
                label: "Quit".into(),
                activate: Box::new(|t: &mut Self| t.act(TrayAction::Quit)),
                ..Default::default()
            }
            .into(),
        );
        items
    }

    fn watcher_online(&self) {
        self.send(Msg::TrayHost(HostEvent::Online));
    }

    fn watcher_offline(&self, _reason: ksni::OfflineReason) -> bool {
        self.send(Msg::TrayHost(HostEvent::Offline));
        true // keep the service: the host may come back (extension turned on, shell restarted)
    }
}

impl Tray {
    fn status_line(&self) -> String {
        let waiting = self.waiting_line();
        match &self.yolo {
            Some(y) => format!("{y} {waiting}"),
            None => waiting,
        }
    }

    fn waiting_line(&self) -> String {
        match (self.signed_in, self.pending) {
            (false, _) => "Not signed in".into(),
            (true, 0) => "Nothing is waiting for you".into(),
            (true, 1) => "1 request waiting".into(),
            (true, n) => format!("{n} requests waiting"),
        }
    }
}

/// Whether a tray host shows the icon, as far as the app can tell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayHost {
    /// The tray service hasn't finished starting.
    Starting,
    /// The icon is registered with a StatusNotifierWatcher (on Ubuntu, the AppIndicators extension).
    Shown,
    /// No watcher to show it, or the tray service couldn't start.
    Missing,
}

/// What happened to the tray, from `spawn` and ksni's callbacks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostEvent {
    /// `spawn` returned a running service. ksni calls nothing when the first registration works (it calls
    /// `watcher_online` only after a `watcher_offline`), so this is the only sign of a tray that was there at
    /// start-up. A missing watcher is reported (`Offline`) before `spawn` returns.
    Started,
    /// `spawn` failed: no tray service at all.
    Failed,
    /// The watcher appeared (the extension was turned on, the shell restarted) and the icon was registered.
    Online,
    /// The watcher is gone, or wasn't there to register with.
    Offline,
}

impl TrayHost {
    pub fn next(self, event: HostEvent) -> Self {
        match (self, event) {
            (_, HostEvent::Online) => TrayHost::Shown,
            (_, HostEvent::Offline | HostEvent::Failed) => TrayHost::Missing,
            // An `Offline` (or `Online`) seen during start-up already decided it.
            (TrayHost::Starting, HostEvent::Started) => TrayHost::Shown,
            (s, HostEvent::Started) => s,
        }
    }

    /// Whether the window should say there's no tray icon. Not while starting: that would flash.
    pub fn missing(self) -> bool {
        self == TrayHost::Missing
    }
}

pub type Handle = ksni::blocking::Handle<Tray>;

/// Starts the tray service. Without a tray host it waits for one (`watcher_online` reports it). The caller
/// reports the outcome as `HostEvent::Started` or `HostEvent::Failed`.
pub fn spawn(tray: Tray) -> Option<Handle> {
    tray.assume_sni_available(true).spawn().ok()
}

#[cfg(test)]
mod tests {
    use super::HostEvent::*;
    use super::TrayHost::{self, *};

    fn run(events: &[super::HostEvent]) -> TrayHost {
        events.iter().fold(Starting, |s, e| s.next(*e))
    }

    #[test]
    fn no_warning_while_starting() {
        assert!(!Starting.missing());
    }

    #[test]
    fn a_first_registration_that_works_shows_the_icon() {
        // Ubuntu with the AppIndicators extension on: ksni calls nothing, `spawn` returns Ok.
        assert_eq!(run(&[Started]), Shown);
        assert!(!run(&[Started]).missing());
    }

    #[test]
    fn no_watcher_at_start_up_is_missing() {
        // ksni reports `watcher_offline` before `spawn` returns, so `Started` arrives second.
        assert_eq!(run(&[Offline, Started]), Missing);
        assert!(run(&[Offline, Started]).missing());
    }

    #[test]
    fn a_watcher_that_appears_later_shows_the_icon() {
        assert_eq!(run(&[Offline, Started, Online]), Shown);
        assert_eq!(run(&[Offline, Online, Started]), Shown);
    }

    #[test]
    fn a_watcher_that_goes_away_is_missing() {
        assert_eq!(run(&[Started, Offline]), Missing);
        assert_eq!(run(&[Started, Offline, Online]), Shown);
    }

    #[test]
    fn a_service_that_cannot_start_is_missing() {
        assert_eq!(run(&[Failed]), Missing);
    }

    mod clicks {
        use super::super::{Tray, TrayAction};
        use crate::app::Msg;
        use ksni::menu::MenuItem;
        use ksni::Tray as _;

        fn tray() -> (Tray, async_channel::Receiver<Msg>) {
            let (tx, rx) = async_channel::unbounded();
            let tray = Tray {
                tx,
                pending: 2,
                signed_in: true,
                autostart: false,
                update: None,
                open_broker: true,
                yolo: None,
            };
            (tray, rx)
        }

        fn labels(t: &Tray) -> Vec<String> {
            t.menu()
                .iter()
                .filter_map(|i| match i {
                    MenuItem::Standard(s) => Some(s.label.clone()),
                    _ => None,
                })
                .collect()
        }

        fn action(rx: &async_channel::Receiver<Msg>) -> (TrayAction, Option<String>) {
            match rx.try_recv() {
                Ok(Msg::Tray(a, token)) => (a, token),
                _ => panic!("expected a tray action"),
            }
        }

        #[test]
        fn left_click_is_activate_not_the_menu() {
            // KDE calls Activate on a left click only when the item isn't menu-only.
            const { assert!(!<Tray as ksni::Tray>::MENU_ON_ACTIVATE) };
        }

        #[test]
        fn activate_opens_the_window() {
            let (mut t, rx) = tray();
            t.activate(0, 0);
            // Outside a D-Bus event there is no activation token.
            assert_eq!(action(&rx), (TrayAction::Open, None));
        }

        #[test]
        fn the_first_menu_item_opens_the_window() {
            // GNOME opens the menu on a left click, so opening the window must be its first item.
            let (mut t, rx) = tray();
            let menu = t.menu();
            let MenuItem::Standard(first) = &menu[0] else {
                panic!("first item is {:?}", menu[0]);
            };
            assert_eq!(first.label, "Open ASB Approver");
            assert!(first.enabled);
            (first.activate)(&mut t);
            assert_eq!(action(&rx), (TrayAction::Open, None));
        }

        #[test]
        fn yolo_mode_shows_its_line_and_only_an_off_item() {
            let (mut t, rx) = tray();
            assert!(!labels(&t).iter().any(|l| l.contains("YOLO")));
            t.yolo = Some(asb_approver_core::text::yolo_on("14:05"));
            let menu = t.menu();
            let MenuItem::Standard(line) = &menu[2] else {
                panic!("third item is {:?}", menu[2]);
            };
            assert!(line.label.starts_with("YOLO mode is ON until 14:05"));
            assert!(!line.enabled);
            let MenuItem::Standard(off) = &menu[3] else {
                panic!("fourth item is {:?}", menu[3]);
            };
            assert_eq!(off.label, "Turn YOLO Mode Off");
            (off.activate)(&mut t);
            assert_eq!(action(&rx), (TrayAction::YoloOff, None));
            assert!(t.status_line().starts_with("YOLO mode is ON"));
            assert!(matches!(t.status(), ksni::Status::NeedsAttention));
        }

        #[test]
        fn the_status_line_follows_and_is_not_clickable() {
            let (t, _rx) = tray();
            let menu = t.menu();
            let MenuItem::Standard(status) = &menu[1] else {
                panic!("second item is {:?}", menu[1]);
            };
            assert_eq!(status.label, "2 requests waiting");
            assert!(!status.enabled);
        }

        #[test]
        fn open_broker_follows_the_status_line_even_with_nothing_waiting() {
            let (mut t, rx) = tray();
            t.pending = 0;
            let menu = t.menu();
            let MenuItem::Standard(item) = &menu[2] else {
                panic!("third item is {:?}", menu[2]);
            };
            assert_eq!(item.label, "Open Broker");
            assert!(item.enabled);
            (item.activate)(&mut t);
            assert_eq!(action(&rx), (TrayAction::OpenBroker, None));
        }

        #[test]
        fn open_broker_is_left_out_without_a_web_address() {
            let (mut t, _rx) = tray();
            t.open_broker = false;
            assert!(!labels(&t).iter().any(|l| l == "Open Broker"));
            t.open_broker = true;
            assert!(labels(&t).iter().any(|l| l == "Open Broker"));
        }
    }
}
