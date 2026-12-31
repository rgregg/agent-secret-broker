//! The window (the Mac popover's equivalent): sign-in, or the pending list with each request's buttons.
//!
//! Every string that comes from a request is attacker-influenced and goes into a plain `gtk::Label` (markup
//! off, the default): never Pango markup or a link.

use crate::app::App;
use crate::desktop;
use adw::prelude::*;
use asb_approver_core::choices::{ttl_label, PageChoices};
use asb_approver_core::session::{ApprovePin, Phase, Settled};
use asb_approver_core::{text, update, ActiveGrant, Decision, PendingRequest};
use gtk::{glib, pango};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;

const CSS: &str = "
.risk { border-radius: 999px; padding: 0 7px; font-size: 0.75em; font-weight: bold; color: white; }
.risk-low { background-color: @success_bg_color; }
.risk-medium { background-color: @warning_bg_color; color: @warning_fg_color; }
.risk-high { background-color: @error_bg_color; }
.risk-other { background-color: alpha(currentColor, 0.45); }
.notice { padding: 6px 12px; background-color: alpha(currentColor, 0.06); }
banner.yolo > revealer > widget { background-color: @error_bg_color; color: @error_fg_color; font-weight: bold; }
.warning-box { padding: 8px 10px; border-radius: 6px; background-color: alpha(@warning_bg_color, 0.18); }
.details { font-family: monospace; font-size: 0.85em; padding: 6px; border-radius: 4px; background-color: alpha(currentColor, 0.06); }
.request { padding: 10px 12px; }
.request.focused { background-color: alpha(@accent_bg_color, 0.10); }
.request-summary label { font-weight: normal; }
.request-summary label.heading, .request-summary label.risk { font-weight: bold; }
.choices { padding: 6px 8px; border-radius: 4px; background-color: alpha(currentColor, 0.06); }
.request-summary label.ai-tag { font-weight: bold; font-size: 0.75em; padding: 0 4px; border-radius: 3px; color: @accent_color; border: 1px solid @accent_color; }
";

pub fn install_css() {
    let provider = gtk::CssProvider::new();
    provider.load_from_string(CSS);
    if let Some(display) = gtk::gdk::Display::default() {
        gtk::style_context_add_provider_for_display(
            &display,
            &provider,
            gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    }
}

pub struct Ui {
    pub window: adw::ApplicationWindow,
    title: adw::WindowTitle,
    /// YOLO mode's red banner, with "Turn YOLO mode off" (shown while the broker reports it on).
    yolo: adw::Banner,
    notices: gtk::Box,
    stack: gtk::Stack,
    // sign-in page
    heading: gtk::Label,
    url_entry: gtk::Entry,
    sign_in_error: gtk::Label,
    sign_in_button: gtk::Button,
    spinner: gtk::Spinner,
    waiting: gtk::Box,
    wait_label: gtk::Label,
    // list page
    list_stack: gtk::Stack,
    rows: gtk::Box,
    empty: adw::StatusPage,
    empty_open_broker: gtk::Button,
    /// Requests that expired with nobody answering (`Session::missed`), under the list.
    missed: gtk::Box,
    missed_key: RefCell<Vec<(String, i64)>>,
    /// Active timed approvals (`Session::grants`), each with Revoke, under the list.
    grants: gtk::Box,
    grants_key: RefCell<Vec<(String, i64, String)>>,
    // footer
    autostart: gtk::CheckButton,
    open_broker: gtk::Button,
    sign_out: gtk::Button,
    version: gtk::Label,
    updating: Rc<Cell<bool>>,
    /// What the rows were last built from. Rows are rebuilt only when it changes, so an open "For…" menu is not
    /// torn down by an unrelated refresh; the age labels are updated in place.
    rendered: RefCell<Option<RowsKey>>,
    ages: RefCell<Vec<(gtk::Label, String, f64)>>,
}

#[derive(PartialEq)]
struct RowsKey {
    requests: Vec<PendingRequest>,
    expanded: Vec<String>,
    busy: Vec<String>,
    focused: Option<String>,
}

fn label(text: &str) -> gtk::Label {
    gtk::Label::builder()
        .label(text)
        .xalign(0.0)
        .wrap(true)
        .wrap_mode(pango::WrapMode::WordChar)
        .build()
}

fn caption(text: &str) -> gtk::Label {
    let l = label(text);
    l.add_css_class("caption");
    l.add_css_class("dim-label");
    l
}

fn clear(b: &gtk::Box) {
    while let Some(c) = b.first_child() {
        b.remove(&c);
    }
}

impl Ui {
    pub fn build(app: &App) -> Ui {
        let updating = Rc::new(Cell::new(false));
        let window = adw::ApplicationWindow::builder()
            .application(&app.app)
            .title("ASB Approver")
            .default_width(460)
            .default_height(620)
            .hide_on_close(true)
            .build();
        let title = adw::WindowTitle::new("ASB Approver", "");
        let header = adw::HeaderBar::builder().title_widget(&title).build();

        // Sign-in page.
        let heading = gtk::Label::builder().xalign(0.0).build();
        heading.add_css_class("title-3");
        let warning = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        warning.add_css_class("warning-box");
        warning.append(&gtk::Image::from_icon_name("dialog-warning-symbolic"));
        let wl = label(text::WARNING);
        wl.set_hexpand(true);
        warning.append(&wl);
        let url_entry = gtk::Entry::builder()
            .placeholder_text("https://broker.example")
            .text(app.settings.borrow().broker_url_text.as_str())
            .input_purpose(gtk::InputPurpose::Url)
            .activates_default(true)
            .build();
        let sign_in_error = label("");
        sign_in_error.add_css_class("error");
        let sign_in_button = gtk::Button::with_label("Sign in");
        sign_in_button.add_css_class("suggested-action");
        let spinner = gtk::Spinner::new();
        let waiting = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        let wait_label = label(
            "Finish signing in in your web browser. The browser hands the answer back to this app.",
        );
        wait_label.set_hexpand(true);
        let cancel = gtk::Button::with_label("Cancel");
        waiting.append(&wait_label);
        waiting.append(&cancel);
        let buttons = gtk::Box::new(gtk::Orientation::Horizontal, 8);
        buttons.set_halign(gtk::Align::End);
        buttons.append(&spinner);
        buttons.append(&sign_in_button);
        let url_label = caption(
            "Broker address: the approval site, or the client URL agents use. The app finds the client API itself.",
        );
        let sign_in_page = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(10)
            .margin_top(16)
            .margin_bottom(16)
            .margin_start(16)
            .margin_end(16)
            .build();
        for w in [
            heading.upcast_ref::<gtk::Widget>(),
            warning.upcast_ref(),
            url_label.upcast_ref(),
            url_entry.upcast_ref(),
            sign_in_error.upcast_ref(),
            buttons.upcast_ref(),
            waiting.upcast_ref(),
        ] {
            sign_in_page.append(w);
        }
        {
            let (a, e) = (app.clone(), url_entry.clone());
            sign_in_button.connect_clicked(move |_| a.begin_sign_in(&e.text()));
            let (a, e) = (app.clone(), url_entry.clone());
            url_entry.connect_activate(move |_| a.begin_sign_in(&e.text()));
            let a = app.clone();
            cancel.connect_clicked(move |_| a.cancel_sign_in());
        }

        // List page.
        let rows = gtk::Box::new(gtk::Orientation::Vertical, 0);
        let scroller = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .vexpand(true)
            .child(&rows)
            .build();
        // Nothing waiting is when the broker's web page (requests, grants, credentials) is most likely wanted.
        let empty_open_broker = gtk::Button::builder()
            .label(text::OPEN_BROKER)
            .halign(gtk::Align::Center)
            .build();
        empty_open_broker.add_css_class("pill");
        {
            let a = app.clone();
            empty_open_broker.connect_clicked(move |_| a.open_broker());
        }
        let empty = adw::StatusPage::builder()
            .icon_name("asb-approver-symbolic")
            .title("Nothing is waiting for you")
            .child(&empty_open_broker)
            .vexpand(true)
            .build();
        let list_stack = gtk::Stack::new();
        list_stack.add_named(&scroller, Some("rows"));
        list_stack.add_named(&empty, Some("empty"));

        let stack = gtk::Stack::new();
        stack.set_vexpand(true);
        let sign_in_scroller = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .child(&sign_in_page)
            .build();
        stack.add_named(&sign_in_scroller, Some("signin"));
        stack.add_named(&list_stack, Some("list"));

        // Footer.
        let autostart = gtk::CheckButton::with_label("Start at login");
        {
            let (a, u) = (app.clone(), updating.clone());
            autostart.connect_toggled(move |b| {
                if !u.get() {
                    a.set_autostart(b.is_active());
                }
            });
        }
        let open_broker = gtk::Button::with_label(text::OPEN_BROKER);
        {
            let a = app.clone();
            open_broker.connect_clicked(move |_| a.open_broker());
        }
        let sign_out = gtk::Button::with_label("Sign out");
        {
            let a = app.clone();
            sign_out.connect_clicked(move |_| a.sign_out());
        }
        let updates = gtk::Button::with_label("Check for updates");
        {
            let a = app.clone();
            updates.connect_clicked(move |_| a.check_updates(true));
        }
        let quit = gtk::Button::with_label("Quit");
        {
            let a = app.clone();
            quit.connect_clicked(move |_| a.quit());
        }
        let footer_row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        footer_row.append(&autostart);
        let spacer = gtk::Box::new(gtk::Orientation::Horizontal, 0);
        spacer.set_hexpand(true);
        footer_row.append(&spacer);
        footer_row.append(&open_broker);
        footer_row.append(&sign_out);
        footer_row.append(&quit);
        let version = caption("");
        let version_row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        version.set_hexpand(true);
        version_row.append(&version);
        version_row.append(&updates);
        let footer = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(6)
            .margin_top(8)
            .margin_bottom(8)
            .margin_start(12)
            .margin_end(12)
            .build();
        footer.append(&footer_row);
        footer.append(&version_row);

        let notices = gtk::Box::new(gtk::Orientation::Vertical, 0);
        let missed = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(4)
            .margin_top(8)
            .margin_bottom(8)
            .margin_start(12)
            .margin_end(12)
            .visible(false)
            .build();
        let grants = gtk::Box::builder()
            .orientation(gtk::Orientation::Vertical)
            .spacing(4)
            .margin_top(8)
            .margin_bottom(8)
            .margin_start(12)
            .margin_end(12)
            .visible(false)
            .build();
        let yolo = adw::Banner::builder()
            .button_label(text::YOLO_OFF)
            .revealed(false)
            .build();
        yolo.add_css_class("yolo");
        {
            let a = app.clone();
            yolo.connect_button_clicked(move |_| a.yolo_off());
        }
        let content = gtk::Box::new(gtk::Orientation::Vertical, 0);
        content.append(&yolo);
        content.append(&notices);
        content.append(&stack);
        content.append(&grants);
        content.append(&missed);
        content.append(&gtk::Separator::new(gtk::Orientation::Horizontal));
        content.append(&footer);

        let view = adw::ToolbarView::new();
        view.add_top_bar(&header);
        view.set_content(Some(&content));
        window.set_content(Some(&view));
        window.set_default_widget(Some(&sign_in_button));
        {
            let a = app.clone();
            window.connect_hide(move |_| a.session.borrow_mut().focused = None);
        }

        Ui {
            window,
            title,
            yolo,
            notices,
            stack,
            heading,
            url_entry,
            sign_in_error,
            sign_in_button,
            spinner,
            waiting,
            wait_label,
            list_stack,
            rows,
            empty,
            empty_open_broker,
            missed,
            missed_key: RefCell::new(Vec::new()),
            grants,
            grants_key: RefCell::new(Vec::new()),
            autostart,
            open_broker,
            sign_out,
            version,
            updating,
            rendered: RefCell::new(None),
            ages: RefCell::new(Vec::new()),
        }
    }

    /// Redraws everything from the app's state.
    pub fn update(&self, app: &App) {
        self.updating.set(true);
        let s = app.session.borrow();
        let signed_out = s.phase == Phase::SignedOut;
        self.title
            .set_subtitle(&if !signed_out && !s.requests.is_empty() {
                format!("{} pending", s.requests.len())
            } else {
                String::new()
            });

        // YOLO mode: the broker approves everything until it ends.
        drop(s);
        match app.yolo_line() {
            Some(line) => {
                self.yolo.set_title(&line);
                self.yolo.set_revealed(true);
            }
            None => self.yolo.set_revealed(false),
        }
        let s = app.session.borrow();

        // Notices.
        clear(&self.notices);
        let mut notices: Vec<(&str, String)> = Vec::new();
        if let Some(v) = &app.update.borrow().available {
            notices.push((
                "software-update-available-symbolic",
                format!("ASB Approver {v} is available. Install it with Software Updater, or: sudo apt update && sudo apt upgrade"),
            ));
        }
        if let Some(m) = &app.update.borrow().message {
            notices.push(("dialog-information-symbolic", m.clone()));
        }
        if !signed_out {
            if s.phase == Phase::Unreachable {
                notices.push((
                    "network-offline-symbolic",
                    "Can't reach the broker. Retrying…".into(),
                ));
            }
            let n = &app.notifications;
            if !n.available() {
                notices.push((
                    "dialog-warning-symbolic",
                    "This isn't a GNOME session, so the app can't tell whether you're here: every push is sent at once.".into(),
                ));
            } else if !n.app_banners_allowed() {
                notices.push((
                    "notifications-disabled-symbolic",
                    "Notifications are off for ASB Approver; turn them on in Settings > Notifications to get banners.".into(),
                ));
            } else if n.do_not_disturb() {
                notices.push((
                    "notifications-disabled-symbolic",
                    "Do Not Disturb is on: you count as away, so every push is sent at once."
                        .into(),
                ));
            }
            if let Some(e) = &s.decide_error {
                notices.push(("dialog-warning-symbolic", e.clone()));
            }
        }
        if let Some(e) = app.autostart_error.borrow().as_ref() {
            notices.push(("dialog-warning-symbolic", e.clone()));
        }
        if app.tray_host.get().missing() {
            notices.push((
                "dialog-information-symbolic",
                "No tray icon: turn on the Ubuntu AppIndicators extension to get one. Closing this window keeps the app \
                 running; open it again from the app grid."
                    .into(),
            ));
        }
        for (icon, t) in notices {
            let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
            row.add_css_class("notice");
            row.append(&gtk::Image::from_icon_name(icon));
            let l = label(&t);
            l.set_hexpand(true);
            row.append(&l);
            self.notices.append(&row);
        }

        // Pages.
        if signed_out {
            self.stack.set_visible_child_name("signin");
            self.heading.set_label(if s.needs_sign_in_again {
                "Sign in again"
            } else {
                "Sign in to your broker"
            });
            let err = app.sign_in_error.borrow().clone().unwrap_or_default();
            self.sign_in_error.set_label(&err);
            self.sign_in_error.set_visible(!err.is_empty());
            let busy = app.signing_in.get();
            self.spinner
                .set_spinning(busy && !app.waiting_for_browser.get());
            self.spinner
                .set_visible(busy && !app.waiting_for_browser.get());
            self.sign_in_button
                .set_label(if busy { "Signing in…" } else { "Sign in" });
            self.sign_in_button.set_sensitive(!busy);
            self.url_entry.set_sensitive(!busy);
            self.waiting.set_visible(app.waiting_for_browser.get());
            self.wait_label.set_label(if app.linking.get() {
                "Your browser opened the broker's approval site to find its client API. Sign in there if asked; \
                 the browser then hands the address back to this app."
            } else {
                "Finish signing in in your web browser. The browser hands the answer back to this app."
            });
            if busy {
                // The approval site may have handed back the client API URL: show where the app signs in.
                let shown = app.settings.borrow().broker_url_text.clone();
                if self.url_entry.text().as_str() != shown {
                    self.url_entry.set_text(&shown);
                }
            }
        } else {
            self.stack.set_visible_child_name("list");
            let sorted = |set: &std::collections::HashSet<String>| {
                let mut v: Vec<String> = set.iter().cloned().collect();
                v.sort();
                v
            };
            let key = RowsKey {
                requests: s.requests.clone(),
                expanded: sorted(&s.expanded),
                busy: sorted(&s.busy),
                focused: s.focused.clone(),
            };
            let now = glib::real_time() as f64 / 1e6;
            if self.rendered.borrow().as_ref() != Some(&key) {
                self.build_rows(app, &key, now);
                *self.rendered.borrow_mut() = Some(key);
            } else {
                for (label, client, created) in self.ages.borrow().iter() {
                    label.set_label(&format!("from {client} · {}", text::age(*created, now)));
                }
            }
        }
        if signed_out {
            *self.rendered.borrow_mut() = None;
        }
        let no_grants: &[ActiveGrant] = &[];
        self.update_grants(app, if signed_out { no_grants } else { &s.grants });
        // shown signed out too: a session that lapsed keeps it (`Session::missed`)
        self.update_missed(app, Some(&s.missed));

        // Open broker: whether or not anything is waiting; off, with the reason, when the address isn't known.
        let web_url = app.web_url();
        let hint = (web_url.is_none())
            .then(|| text::open_broker_hint(app.settings.borrow().saved.is_some()));
        self.open_broker.set_sensitive(web_url.is_some());
        self.open_broker.set_tooltip_text(Some(
            web_url
                .as_deref()
                .unwrap_or_else(|| hint.unwrap_or_default()),
        ));
        self.empty_open_broker.set_visible(web_url.is_some());
        self.empty.set_description(hint);

        // Footer.
        self.autostart.set_active(desktop::autostart_enabled());
        self.sign_out.set_visible(!signed_out);
        self.version
            .set_label(&format!("Version {}", update::current_version()));
        self.updating.set(false);
    }

    /// Active timed approvals: what each covers (the broker's words), its credentials, client and end, and a Revoke
    /// button. Rebuilt only when the list changes, so an unrelated refresh does not move the buttons.
    fn update_grants(&self, app: &App, grants: &[ActiveGrant]) {
        let key: Vec<(String, i64, String)> = grants
            .iter()
            .map(|g| (g.id.clone(), g.until, g.covers.clone()))
            .collect();
        if *self.grants_key.borrow() == key {
            return;
        }
        clear(&self.grants);
        self.grants.set_visible(!grants.is_empty());
        if !grants.is_empty() {
            let title = label(text::GRANTS_HEADING);
            title.add_css_class("heading");
            self.grants.append(&title);
            for g in grants {
                let row = gtk::Box::new(gtk::Orientation::Horizontal, 8);
                let lines = gtk::Box::new(gtk::Orientation::Vertical, 2);
                lines.set_hexpand(true);
                let covers = label(&g.covers);
                covers.set_wrap(true);
                covers.set_max_width_chars(60);
                lines.append(&covers);
                let until = glib::DateTime::from_unix_local(g.until)
                    .and_then(|d| d.format("%H:%M"))
                    .map(|t| t.to_string())
                    .unwrap_or_default();
                lines.append(&caption(&text::grant_detail(
                    &g.credentials,
                    &g.client_name,
                    &until,
                )));
                row.append(&lines);
                let revoke = gtk::Button::with_label(text::GRANT_REVOKE);
                revoke.add_css_class("destructive-action");
                revoke.set_valign(gtk::Align::Center);
                {
                    let (a, id) = (app.clone(), g.id.clone());
                    revoke.connect_clicked(move |b| {
                        b.set_sensitive(false);
                        a.revoke_grant(&id);
                    });
                }
                row.append(&revoke);
                self.grants.append(&row);
            }
        }
        *self.grants_key.borrow_mut() = key;
    }

    /// The missed list: "Expired: <credentials>" and when, newest first, with a Clear button. Rebuilt only when
    /// it changes.
    fn update_missed(&self, app: &App, missed: Option<&VecDeque<Settled>>) {
        let key: Vec<(String, i64)> = missed
            .map(|all| all.iter().map(|m| (m.id.clone(), m.at as i64)).collect())
            .unwrap_or_default();
        if *self.missed_key.borrow() == key {
            return;
        }
        clear(&self.missed);
        self.missed.set_visible(!key.is_empty());
        if !key.is_empty() {
            let head = gtk::Box::new(gtk::Orientation::Horizontal, 6);
            let title = label("Missed");
            title.add_css_class("heading");
            title.set_hexpand(true);
            head.append(&title);
            let clear_button = gtk::Button::with_label("Clear");
            clear_button.add_css_class("flat");
            {
                let a = app.clone();
                clear_button.connect_clicked(move |_| a.clear_missed());
            }
            head.append(&clear_button);
            self.missed.append(&head);
            for m in missed.into_iter().flatten() {
                let when = glib::DateTime::from_unix_local(m.at as i64)
                    .and_then(|d| d.format("%H:%M"))
                    .map(|g| g.to_string())
                    .unwrap_or_default();
                self.missed
                    .append(&caption(&format!("{} · {} · {when}", m.title, m.body)));
            }
        }
        *self.missed_key.borrow_mut() = key;
    }

    fn build_rows(&self, app: &App, key: &RowsKey, now: f64) {
        clear(&self.rows);
        self.ages.borrow_mut().clear();
        if key.requests.is_empty() {
            self.list_stack.set_visible_child_name("empty");
            return;
        }
        self.list_stack.set_visible_child_name("rows");
        let mut focus_target: Option<gtk::Widget> = None;
        for (i, r) in key.requests.iter().enumerate() {
            if i > 0 {
                self.rows
                    .append(&gtk::Separator::new(gtk::Orientation::Horizontal));
            }
            let focused = key.focused.as_deref() == Some(r.id.as_str());
            let (row, first_button, age) = request_row(
                app,
                &self.window,
                r,
                key.expanded.contains(&r.id),
                key.busy.contains(&r.id),
                focused,
                now,
            );
            if focused {
                focus_target = first_button;
            }
            self.ages
                .borrow_mut()
                .push((age, text::client_name(r), r.created));
            self.rows.append(&row);
        }
        if let Some(w) = focus_target {
            // Scroll the banner's request into view once laid out.
            glib::idle_add_local_once(move || {
                w.grab_focus();
            });
        }
    }
}

/// One pending request. Collapsed: design v2's four facts (credential, risk badge, the machine asking, and what
/// the agent is trying to do, marked AI when a model wrote it). Expanded (the advanced view): also the target, the
/// risk reasons, the masked details and the mode. The main action is "Allow for N min" where the broker offers one. Returns the row, its first button and its age label.
fn request_row(
    app: &App,
    window: &adw::ApplicationWindow,
    r: &PendingRequest,
    expanded: bool,
    busy: bool,
    focused: bool,
    now: f64,
) -> (gtk::Widget, Option<gtk::Widget>, gtk::Label) {
    let row = gtk::Box::new(gtk::Orientation::Vertical, 8);
    row.add_css_class("request");
    if focused {
        row.add_css_class("focused");
    }

    // Summary (a flat button that expands the row).
    let summary_box = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let arrow = gtk::Image::from_icon_name(if expanded {
        "pan-down-symbolic"
    } else {
        "pan-end-symbolic"
    });
    arrow.set_valign(gtk::Align::Start);
    arrow.set_margin_top(3);
    summary_box.append(&arrow);
    let col = gtk::Box::new(gtk::Orientation::Vertical, 3);
    col.set_hexpand(true);
    let title_row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    let title = label(&text::credential_line(r));
    title.add_css_class("heading");
    title.set_hexpand(true);
    if !expanded {
        title.set_wrap(false);
        title.set_ellipsize(pango::EllipsizeMode::End);
    }
    title_row.append(&title);
    if let Some(level) = r
        .risk
        .as_ref()
        .and_then(|k| k.level.as_deref())
        .filter(|l| !l.is_empty())
    {
        let badge = gtk::Label::new(Some(&level.to_uppercase()));
        badge.add_css_class("risk");
        badge.add_css_class(match level.to_ascii_lowercase().as_str() {
            "low" => "risk-low",
            "medium" => "risk-medium",
            "high" => "risk-high",
            _ => "risk-other",
        });
        badge.set_valign(gtk::Align::Center);
        title_row.append(&badge);
    }
    col.append(&title_row);
    let sub = caption(&format!(
        "from {} · {}",
        text::machine(r),
        text::age(r.created, now)
    ));
    sub.set_wrap(false);
    sub.set_ellipsize(pango::EllipsizeMode::End);
    col.append(&sub);
    if !r.notified {
        let assessing = caption("Assessing…");
        assessing.add_css_class("italic");
        col.append(&assessing);
    }
    if let Some(summary) = text::description(r, !expanded) {
        let line = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        if text::description_is_ai(r) {
            let tag = gtk::Label::new(Some("AI"));
            tag.add_css_class("ai-tag");
            tag.set_valign(gtk::Align::Start);
            tag.set_tooltip_text(Some("Written by a model from the request; not verified."));
            line.append(&tag);
        }
        let l = label(&summary);
        l.set_hexpand(true);
        if !expanded {
            l.set_lines(2);
            l.set_ellipsize(pango::EllipsizeMode::End);
        }
        line.append(&l);
        col.append(&line);
    }
    if let Some(hold) = r.hold.as_deref().filter(|h| !h.is_empty()) {
        let l = caption(hold);
        l.add_css_class("warning");
        col.append(&l);
    }
    summary_box.append(&col);
    let toggle = gtk::Button::builder().child(&summary_box).build();
    toggle.add_css_class("flat");
    toggle.add_css_class("request-summary");
    {
        let (a, id) = (app.clone(), r.id.clone());
        toggle.connect_clicked(move |_| a.toggle_expanded(&id));
    }
    row.append(&toggle);

    // The buttons that approve with the page's choices: relabelled (the second field) and turned off as picks change.
    let approve_buttons: ApproveButtons = Rc::default();
    if expanded {
        let more = gtk::Box::new(gtk::Orientation::Vertical, 6);
        more.set_margin_start(26);
        if let Some(target) = r.target.as_deref().filter(|t| !t.is_empty()) {
            let l = label(target);
            l.add_css_class("monospace");
            l.add_css_class("caption");
            l.set_selectable(true);
            more.append(&l);
        }
        if let Some(reasons) = r
            .risk
            .as_ref()
            .map(|k| &k.reasons)
            .filter(|v| !v.is_empty())
        {
            more.append(&caption(&format!("Why: {}", reasons.join("; "))));
        }
        if let Some(details) = &r.details {
            let l = label(text::render_details(details).trim_end());
            l.add_css_class("details");
            l.set_selectable(true);
            more.append(&l);
        }
        if let Some(review) = &r.review {
            // The exact text the approval page shows; Approve is offered only while it is on screen.
            let l = label(&review.text);
            l.add_css_class("monospace");
            l.add_css_class("review");
            l.set_selectable(true);
            l.set_margin_top(4);
            l.set_margin_bottom(4);
            l.set_margin_start(6);
            l.set_margin_end(6);
            let scroll = gtk::ScrolledWindow::builder()
                .child(&l)
                .hscrollbar_policy(gtk::PolicyType::Never)
                .propagate_natural_height(true)
                .max_content_height(360)
                // a long review shows it scrolls: nothing below the fold hides behind a hidden scrollbar
                .overlay_scrolling(false)
                .build();
            scroll.add_css_class("card");
            more.append(&scroll);
        }
        if let Some(section) = choices_section(app, r, &approve_buttons) {
            more.append(&section);
        }
        more.append(&caption(&format!("Mode: {}", r.mode)));
        row.append(&more);
    }

    // Buttons for exactly the request's `actions`, plus "Open in browser".
    let bar = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    bar.set_margin_start(26);
    bar.set_sensitive(!busy);
    let mut first: Option<gtk::Widget> = None;
    let mut push = |w: gtk::Widget| {
        if first.is_none() {
            first = Some(w.clone());
        }
        bar.append(&w);
    };
    let decide_button = |label: &str, d: Decision| {
        let b = gtk::Button::with_label(label);
        let (a, id) = (app.clone(), r.id.clone());
        b.connect_clicked(move |_| a.decide(&id, d));
        b
    };
    if r.actions.contains(&Decision::Deny) {
        let b = decide_button("Deny", Decision::Deny);
        b.add_css_class("destructive-action");
        push(b.upcast());
    }
    if r.entry_url.is_some() {
        // A value is typed on the approval page: the app can only open it there.
        let b = gtk::Button::with_label(text::ENTER_VALUE);
        b.add_css_class("suggested-action");
        let (a, req) = (app.clone(), r.clone());
        b.connect_clicked(move |_| a.open_entry(&req));
        push(b.upcast());
    }
    if r.actions.contains(&Decision::Approve) {
        if r.review.is_some() && !expanded {
            // Read first: this opens the review, which holds the Approve button.
            let b = gtk::Button::with_label("Review…");
            b.add_css_class("suggested-action");
            let (a, id) = (app.clone(), r.id.clone());
            b.connect_clicked(move |_| a.toggle_expanded(&id));
            push(b.upcast());
        } else {
            // Approve asks the questions due for the window's picks when clicked (the review's, or the broker's
            // in its place), so a pick made since the row was built is asked about too.
            let approve_button = |label: &str, relabel: bool| {
                let b = gtk::Button::with_label(label);
                let (a, req, w) = (app.clone(), r.clone(), window.clone());
                b.connect_clicked(move |_| approve_clicked(&a, &w, &req));
                approve_buttons.borrow_mut().push((b.clone(), relabel));
                b
            };
            let asks = r.review.as_ref().is_some_and(|v| v.confirm.is_some());
            match r.default_grant {
                Some(g @ Decision::Grant(..)) if !asks => {
                    // Design v2's main action: the approver's usual duration (a `risk` grant only). Once stays.
                    let once = approve_button("Once", false);
                    once.set_tooltip_text(Some("Approve this request only"));
                    push(once.upcast());
                    let b = decide_button(&text::quick_title(g), g);
                    b.add_css_class("suggested-action");
                    push(b.upcast());
                }
                _ => {
                    let b = approve_button(&approve_title(app, r), true);
                    b.add_css_class("suggested-action");
                    push(b.upcast());
                }
            }
        }
    }
    sync_approve(app, r, &approve_buttons);
    // A request with a review offers nothing that approves until the review is on screen.
    let reviewed_hidden = r.review.is_some() && !expanded;
    let grants = if reviewed_hidden {
        vec![]
    } else {
        text::grant_options(r)
    };
    if !grants.is_empty() {
        // "Keep approving for…": one section per kind (the broker's words), its minutes as buttons; `any`
        // (everything with this credential), and any kind the broker asks about, asks its question first.
        let popover = gtk::Popover::new();
        let list = gtk::Box::new(gtk::Orientation::Vertical, 4);
        for opt in grants {
            let head = gtk::Label::new(Some(&opt.label));
            head.set_wrap(true);
            head.set_max_width_chars(48);
            head.set_xalign(0.0);
            head.add_css_class("caption-heading");
            list.append(&head);
            let row = gtk::Box::new(gtk::Orientation::Horizontal, 4);
            for m in opt.minutes {
                let label = text::duration_label(m);
                let b = gtk::Button::with_label(&label);
                b.add_css_class("flat");
                let d = Decision::Grant(opt.kind, m);
                let (a, req, p, w) = (app.clone(), r.clone(), popover.clone(), window.clone());
                let confirm = opt.confirm.clone();
                b.connect_clicked(move |_| {
                    p.popdown();
                    match &confirm {
                        Some(q) => confirm_grant(&a, &w, &req, d, &label, q),
                        None => a.decide(&req.id, d),
                    }
                });
                row.append(&b);
            }
            list.append(&row);
        }
        popover.set_child(Some(&list));
        let mb = gtk::MenuButton::builder()
            .label("For…")
            .popover(&popover)
            .build();
        push(mb.upcast());
    }
    let always = if reviewed_hidden {
        vec![]
    } else {
        text::always_options(r)
    };
    if !always.is_empty() {
        // "Always…": one button per kind, in the broker's words; each asks the broker's question first.
        let popover = gtk::Popover::new();
        let list = gtk::Box::new(gtk::Orientation::Vertical, 4);
        for opt in always {
            let b = gtk::Button::with_label(&opt.label);
            b.add_css_class("flat");
            if let Some(l) = b.child().and_downcast::<gtk::Label>() {
                l.set_wrap(true);
                l.set_max_width_chars(48);
                l.set_xalign(0.0);
            }
            let d = Decision::Always(opt.kind);
            let (a, req, p, w) = (app.clone(), r.clone(), popover.clone(), window.clone());
            b.connect_clicked(move |_| {
                p.popdown();
                confirm_always(&a, &w, &req, d, &opt.confirm);
            });
            list.append(&b);
        }
        popover.set_child(Some(&list));
        let mb = gtk::MenuButton::builder()
            .label("Always…")
            .popover(&popover)
            .build();
        push(mb.upcast());
    }
    let spacer = gtk::Box::new(gtk::Orientation::Horizontal, 0);
    spacer.set_hexpand(true);
    bar.append(&spacer);
    if r.browser_url.is_some() {
        let b = gtk::Button::with_label("Open in browser");
        b.add_css_class("flat");
        let (a, req) = (app.clone(), r.clone());
        b.connect_clicked(move |_| a.open_in_browser(&req));
        bar.append(&b);
    }
    row.append(&bar);
    (row.upcast(), first, sub)
}

/// The buttons that approve a request with the page's choices, and whether each shows the picks' title.
type ApproveButtons = Rc<RefCell<Vec<(gtk::Button, bool)>>>;

/// Approve's title for the window's picks: the host-key option's words or "Apply N of M", else the review's label.
fn approve_title(app: &App, r: &PendingRequest) -> String {
    app.picks(&r.id)
        .approve_label(r.choices.as_ref(), &text::approve_label(r))
}

/// Brings the Approve buttons in line with the window's picks: their title, and off while the picks cannot be
/// approved (no entry picked, a host-key pick no longer offered).
fn sync_approve(app: &App, r: &PendingRequest, buttons: &ApproveButtons) {
    let Some(c) = r.choices.as_ref() else {
        return;
    };
    let valid = app.picks(&r.id).valid(c);
    let title = approve_title(app, r);
    for (b, relabel) in buttons.borrow().iter() {
        if *relabel {
            b.set_label(&title);
        }
        b.set_sensitive(valid);
    }
}

fn approve_clicked(app: &App, window: &adw::ApplicationWindow, r: &PendingRequest) {
    let Some(pin) = app.approve_pin(&r.id) else {
        return;
    };
    if pin.questions.is_empty() {
        app.decide(&r.id, Decision::Approve);
    } else {
        confirm_review(app, window, r, pin);
    }
}

/// Approving asks the questions due first (the review's, or the broker's for the picks). The review's digest is
/// captured now, so the approval is of the review this dialog was opened on (a review that changed meanwhile is
/// refused with 409), and it is sent only while it would ask and send the same (`Session::approve_asked`).
fn confirm_review(app: &App, window: &adw::ApplicationWindow, r: &PendingRequest, pin: ApprovePin) {
    let Some(digest) = r.review.as_ref().map(|v| v.digest.clone()) else {
        return;
    };
    let label = approve_title(app, r);
    let dialog = adw::AlertDialog::new(
        Some(&format!("{label}?")),
        Some(&pin.questions.join("\n\n")),
    );
    dialog.add_response("cancel", "Cancel");
    dialog.add_response("approve", &label);
    dialog.set_response_appearance("approve", adw::ResponseAppearance::Destructive);
    dialog.set_default_response(Some("cancel"));
    dialog.set_close_response("cancel");
    let (a, id) = (app.clone(), r.id.clone());
    dialog.connect_response(None, move |_, response| {
        if response == "approve" {
            a.approve_asked(&id, &digest, &pin);
        }
    });
    dialog.present(Some(window));
}

/// The page's other choices (approver API level 5) in an expanded row: remember or replace a host key, shorten a
/// session's limits, approve a plan for less time, pick a proposal's entries and shorten their expiry. They start
/// at the page's most literal choice and go with Approve only; the broker checks each one again. Every label is
/// the broker's, in a plain label.
fn choices_section(app: &App, r: &PendingRequest, buttons: &ApproveButtons) -> Option<gtk::Box> {
    let c: &PageChoices = r
        .choices
        .as_ref()
        .filter(|c| !c.is_empty() && r.actions.contains(&Decision::Approve))?;
    let picks = app.picks(&r.id);
    let section = gtk::Box::new(gtk::Orientation::Vertical, 4);
    section.add_css_class("choices");
    let head = caption("Choices (these go with Approve)");
    head.add_css_class("caption-heading");
    section.append(&head);
    // Applies a change to the window's picks, then updates the Approve buttons.
    let change = {
        let (a, req, buttons) = (app.clone(), r.clone(), buttons.clone());
        Rc::new(
            move |f: &dyn Fn(&mut asb_approver_core::choices::ChoicePicks)| {
                let mut p = a.picks(&req.id);
                f(&mut p);
                a.set_picks(&req.id, p);
                sync_approve(&a, &req, &buttons);
            },
        )
    };

    if let Some(ex) = &c.exec_host {
        section.append(&caption("Host key"));
        let mut group: Option<gtk::CheckButton> = None;
        for o in &ex.options {
            let b = gtk::CheckButton::with_label(&o.label);
            b.set_group(group.as_ref());
            b.set_active(picks.exec_host == o.value);
            if let Some(l) = b.child().and_downcast::<gtk::Label>() {
                l.set_wrap(true);
                l.set_xalign(0.0);
            }
            let (change, value) = (change.clone(), o.value.clone());
            b.connect_toggled(move |b| {
                if b.is_active() {
                    change(&|p| p.exec_host = value.clone());
                }
            });
            group.get_or_insert(b.clone());
            section.append(&b);
        }
        if let Some(why) = ex.not_offered.as_deref().filter(|w| !w.is_empty()) {
            section.append(&caption(&format!("Remembering it is not offered: {why}.")));
        }
    }

    if let Some(lim) = c.session_limits {
        let spin_row = |text: &str, min: i64, max: i64, step: f64, value: i64| {
            let row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
            let spin = gtk::SpinButton::with_range(min as f64, max.max(min) as f64, step);
            spin.set_digits(0);
            spin.set_value(value as f64);
            let l = caption(text);
            l.set_hexpand(true);
            row.append(&l);
            row.append(&spin);
            (row, spin, l)
        };
        let ttl = picks.ttl_s.unwrap_or(lim.ttl_s.max);
        let (row, spin, l) = spin_row(
            &format!("Open for at most {}", ttl_label(ttl)),
            lim.ttl_s.min,
            lim.ttl_s.max,
            60.0,
            ttl,
        );
        let ch = change.clone();
        spin.connect_value_changed(move |s| {
            let v = s.value() as i64;
            l.set_label(&format!("Open for at most {}", ttl_label(v)));
            ch(&|p| p.ttl_s = Some(v));
        });
        section.append(&row);
        let calls = picks.max_calls.unwrap_or(lim.max_calls.max);
        let (row, spin, _) = spin_row(
            "Calls at most",
            lim.max_calls.min,
            lim.max_calls.max,
            1.0,
            calls,
        );
        let ch = change.clone();
        spin.connect_value_changed(move |s| {
            let v = s.value() as i64;
            ch(&|p| p.max_calls = Some(v));
        });
        section.append(&row);
    }

    let drop_down = |text: &str, labels: Vec<&str>, selected: usize| {
        let row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        let l = caption(text);
        l.set_hexpand(true);
        row.append(&l);
        let dd = gtk::DropDown::from_strings(&labels);
        dd.set_selected(selected as u32);
        row.append(&dd);
        (row, dd)
    };
    if let Some(durs) = c.plan_durations.as_ref().filter(|d| !d.is_empty()) {
        let at = picks
            .plan_granted_s
            .and_then(|s| durs.iter().position(|d| d.seconds == s))
            .unwrap_or(0);
        let (row, dd) = drop_down(
            "Approve for",
            durs.iter().map(|d| d.label.as_str()).collect(),
            at,
        );
        let (ch, secs) = (
            change.clone(),
            durs.iter().map(|d| d.seconds).collect::<Vec<_>>(),
        );
        dd.connect_selected_notify(move |dd| {
            if let Some(s) = secs.get(dd.selected() as usize).copied() {
                ch(&|p| p.plan_granted_s = Some(s));
            }
        });
        section.append(&row);
    }

    if let Some(entries) = c.entries.as_ref().filter(|e| !e.is_empty()) {
        let none = caption("Pick at least one entry, or deny the proposal.");
        none.add_css_class("warning");
        none.set_visible(picks.picked(c).is_empty());
        for e in entries {
            let b = gtk::CheckButton::with_label(&e.label);
            b.set_active(picks.apply.contains(&e.index));
            if let Some(l) = b.child().and_downcast::<gtk::Label>() {
                l.set_wrap(true);
                l.set_xalign(0.0);
            }
            let (ch, index, none, a, req) = (
                change.clone(),
                e.index,
                none.clone(),
                app.clone(),
                r.clone(),
            );
            b.connect_toggled(move |b| {
                let on = b.is_active();
                ch(&|p| {
                    if on {
                        p.apply.insert(index);
                    } else {
                        p.apply.remove(&index);
                    }
                });
                let picked = req.choices.as_ref().map(|c| a.picks(&req.id).picked(c));
                none.set_visible(picked.is_some_and(|p| p.is_empty()));
            });
            section.append(&b);
        }
        section.append(&none);
    }

    if let Some(expiry) = c.rules_expiry.as_ref().filter(|e| !e.is_empty()) {
        let at = expiry
            .iter()
            .position(|o| o.value == picks.rules_expiry)
            .unwrap_or(0);
        let (row, dd) = drop_down(
            "Expires",
            expiry.iter().map(|o| o.label.as_str()).collect(),
            at,
        );
        let (ch, values) = (
            change,
            expiry.iter().map(|o| o.value.clone()).collect::<Vec<_>>(),
        );
        dd.connect_selected_notify(move |dd| {
            if let Some(v) = values.get(dd.selected() as usize).cloned() {
                ch(&|p| p.rules_expiry = v.clone());
            }
        });
        section.append(&row);
    }
    Some(section)
}

/// A grant whose kind needs a second tap (option 4, anything with this credential; a root command's every root
/// command from this machine) asks the broker's question. On a request whose review asks its own question (a root
/// command) the dialog asks both, and the grant is sent with that review's digest, pinned now.
fn confirm_grant(
    app: &App,
    window: &adw::ApplicationWindow,
    r: &PendingRequest,
    d: Decision,
    duration: &str,
    question: &str,
) {
    // the digest shown now, whether or not the review asks a question of its own
    let review = r
        .review
        .as_ref()
        .map(|v| (v.confirm.clone(), v.digest.clone()));
    let message = match &review {
        Some((Some(q), _)) => format!("{q}\n\n{question}"),
        _ => question.to_string(),
    };
    let dialog = adw::AlertDialog::new(Some(&format!("Approve for {duration}?")), Some(&message));
    dialog.add_response("cancel", "Cancel");
    dialog.add_response("grant", &format!("Approve for {duration}"));
    dialog.set_response_appearance("grant", adw::ResponseAppearance::Destructive);
    dialog.set_default_response(Some("cancel"));
    dialog.set_close_response("cancel");
    let (a, id) = (app.clone(), r.id.clone());
    dialog.connect_response(None, move |_, response| {
        if response == "grant" {
            match &review {
                Some((_, digest)) => a.decide_confirmed(&id, d, digest),
                None => a.decide(&id, d),
            }
        }
    });
    dialog.present(Some(window));
}

/// "Always…" asks the broker's question first (with the review's own, and its digest pinned now, when it has one).
fn confirm_always(
    app: &App,
    window: &adw::ApplicationWindow,
    r: &PendingRequest,
    d: Decision,
    question: &str,
) {
    // the digest shown now, whether or not the review asks a question of its own
    let review = r
        .review
        .as_ref()
        .map(|v| (v.confirm.clone(), v.digest.clone()));
    let message = match &review {
        Some((Some(q), _)) => format!("{q}\n\n{question}"),
        _ => question.to_string(),
    };
    let dialog = adw::AlertDialog::new(Some("Always approve?"), Some(&message));
    dialog.add_response("cancel", "Cancel");
    dialog.add_response("always", "Always approve");
    dialog.set_response_appearance("always", adw::ResponseAppearance::Suggested);
    dialog.set_default_response(Some("cancel"));
    dialog.set_close_response("cancel");
    let (a, id) = (app.clone(), r.id.clone());
    dialog.connect_response(None, move |_, response| {
        if response == "always" {
            match &review {
                Some((_, digest)) => a.decide_confirmed(&id, d, digest),
                None => a.decide(&id, d),
            }
        }
    });
    dialog.present(Some(window));
}
