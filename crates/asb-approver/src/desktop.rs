//! The desktop around the app: the settings file, "Start at login", and what GNOME says about the user
//! (notifications allowed, Do Not Disturb, idle time, screen lock). Every probe fails safe: when something
//! cannot be read, the user does not count as present, so the phone push is never held back by mistake.

use asb_approver_core::{ApproverConfig, OidcEndpoints};
use gtk::gio;
use gtk::glib;
use gtk::prelude::*;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const APP_ID: &str = "io.github.rgregg.asb-approver";

/// The broker and identity-provider settings kept between launches (no secrets: the tokens live only in the
/// Secret Service).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SavedBroker {
    pub broker_url: String,
    pub config: ApproverConfig,
    pub endpoints: OidcEndpoints,
    /// The address typed at sign-in when it turned out to be the approval site (the client API was looked up
    /// there): "Open broker" opens it when the broker doesn't report its web address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub site_url: Option<String>,
}

impl SavedBroker {
    /// The broker's web page, for "Open broker" (`link::web_url`).
    pub fn web_url(&self) -> Option<String> {
        asb_approver_core::link::web_url(self.config.web_url.as_deref(), self.site_url.as_deref())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Settings {
    /// What the user typed as the broker's client URL.
    #[serde(default)]
    pub broker_url_text: String,
    #[serde(default)]
    pub saved: Option<SavedBroker>,
    /// The newest release this app already announced (one notification per version).
    #[serde(default)]
    pub announced_version: Option<String>,
}

fn settings_path() -> PathBuf {
    glib::user_config_dir()
        .join("asb-approver")
        .join("settings.json")
}

impl Settings {
    pub fn load() -> Settings {
        std::fs::read(settings_path())
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn store(&self) {
        let path = settings_path();
        let Some(dir) = path.parent() else { return };
        let _ = std::fs::create_dir_all(dir);
        let tmp = path.with_extension("json.tmp");
        if let Ok(json) = serde_json::to_vec_pretty(self) {
            if std::fs::write(&tmp, json).is_ok() {
                let _ = std::fs::rename(&tmp, &path);
            }
        }
    }
}

/// This computer's name as a `device` label (`notify.DEVICE_RE`).
pub fn device_label() -> String {
    asb_approver_core::text::device_label(glib::host_name().as_str())
}

// ---- Start at login ----

fn autostart_path() -> PathBuf {
    glib::user_config_dir()
        .join("autostart")
        .join(format!("{APP_ID}.desktop"))
}

pub fn autostart_enabled() -> bool {
    autostart_path().exists()
}

/// Writes or removes `~/.config/autostart/<app id>.desktop`, which starts the app without its window.
pub fn set_autostart(on: bool) -> Result<(), String> {
    let path = autostart_path();
    if !on {
        return match std::fs::remove_file(&path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("Couldn't turn off Start at login: {e}")),
        };
    }
    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.to_str().map(str::to_string))
        .filter(|p| !p.contains(['"', '\\', '`', '$', '\n']))
        .unwrap_or_else(|| "asb-approver".into());
    let entry = format!(
        "[Desktop Entry]\nType=Application\nName=ASB Approver\nComment=Approve or deny agent secret broker requests\n\
         Exec=\"{exe}\" --background\nIcon={APP_ID}\nTerminal=false\nNoDisplay=true\nX-GNOME-Autostart-enabled=true\n"
    );
    let dir = path.parent().ok_or("no autostart directory")?;
    std::fs::create_dir_all(dir)
        .and_then(|_| std::fs::write(&path, entry))
        .map_err(|e| format!("Couldn't turn on Start at login: {e}"))
}

// ---- Notifications and Do Not Disturb (GSettings) ----

/// GNOME's notification settings: the global Do Not Disturb switch and this app's own switches. Absent schemas
/// (not GNOME) read as "not allowed".
pub struct NotificationSettings {
    global: Option<gio::Settings>,
    app: Option<gio::Settings>,
}

fn schema_exists(id: &str) -> bool {
    gio::SettingsSchemaSource::default()
        .and_then(|s| s.lookup(id, true))
        .is_some()
}

impl NotificationSettings {
    pub fn new() -> NotificationSettings {
        let global = schema_exists("org.gnome.desktop.notifications")
            .then(|| gio::Settings::new("org.gnome.desktop.notifications"));
        let app = schema_exists("org.gnome.desktop.notifications.application").then(|| {
            let path = format!(
                "/org/gnome/desktop/notifications/application/{}/",
                APP_ID.replace('.', "-").to_lowercase()
            );
            gio::Settings::with_path("org.gnome.desktop.notifications.application", &path)
        });
        NotificationSettings { global, app }
    }

    /// Do Not Disturb (GNOME's `show-banners` off).
    pub fn do_not_disturb(&self) -> bool {
        self.global
            .as_ref()
            .is_some_and(|g| !g.boolean("show-banners"))
    }

    /// This app's notifications are on and pop up as banners (Settings > Notifications > ASB Approver).
    pub fn app_banners_allowed(&self) -> bool {
        match &self.app {
            Some(a) => a.boolean("enable") && a.boolean("show-banners"),
            None => false,
        }
    }

    /// Whether this is a GNOME session at all (the settings exist).
    pub fn available(&self) -> bool {
        self.global.is_some() && self.app.is_some()
    }

    pub fn connect_changed(&self, f: impl Fn() + Clone + 'static) {
        for s in [&self.global, &self.app].into_iter().flatten() {
            let f = f.clone();
            s.connect_changed(None, move |_, _| f());
        }
    }
}

// ---- Idle and lock (GNOME Shell / Mutter over D-Bus) ----

/// Milliseconds since the last keyboard or mouse input (Mutter's idle monitor; works on Wayland).
pub async fn idle_ms(conn: &gio::DBusConnection) -> Option<u64> {
    let v = conn
        .call_future(
            Some("org.gnome.Mutter.IdleMonitor"),
            "/org/gnome/Mutter/IdleMonitor/Core",
            "org.gnome.Mutter.IdleMonitor",
            "GetIdletime",
            None,
            Some(glib::VariantTy::new("(t)").ok()?),
            gio::DBusCallFlags::NONE,
            2000,
        )
        .await
        .ok()?;
    v.get::<(u64,)>().map(|(t,)| t)
}

/// Whether the screen shield (lock screen) is up.
pub async fn screen_locked(conn: &gio::DBusConnection) -> Option<bool> {
    let v = conn
        .call_future(
            Some("org.gnome.ScreenSaver"),
            "/org/gnome/ScreenSaver",
            "org.gnome.ScreenSaver",
            "GetActive",
            None,
            Some(glib::VariantTy::new("(b)").ok()?),
            gio::DBusCallFlags::NONE,
            2000,
        )
        .await
        .ok()?;
    v.get::<(bool,)>().map(|(b,)| b)
}

/// Calls `f(locked)` when the lock screen goes up or down.
pub fn on_lock_changed(
    conn: &gio::DBusConnection,
    f: impl Fn(bool) + 'static,
) -> gio::SignalSubscription {
    conn.subscribe_to_signal(
        Some("org.gnome.ScreenSaver"),
        Some("org.gnome.ScreenSaver"),
        Some("ActiveChanged"),
        Some("/org/gnome/ScreenSaver"),
        None,
        gio::DBusSignalFlags::NONE,
        move |s| {
            if let Some((b,)) = s.parameters.get::<(bool,)>() {
                f(b)
            }
        },
    )
}

/// Calls `f(going_to_sleep)` around system suspend (logind `PrepareForSleep`).
pub fn on_sleep(
    system: &gio::DBusConnection,
    f: impl Fn(bool) + 'static,
) -> gio::SignalSubscription {
    system.subscribe_to_signal(
        Some("org.freedesktop.login1"),
        Some("org.freedesktop.login1.Manager"),
        Some("PrepareForSleep"),
        Some("/org/freedesktop/login1"),
        None,
        gio::DBusSignalFlags::NONE,
        move |s| {
            if let Some((b,)) = s.parameters.get::<(bool,)>() {
                f(b)
            }
        },
    )
}
