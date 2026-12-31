//! The app: one `App` on the GTK main thread. Network work runs on worker threads and comes back as `Msg`s;
//! the rules live in `asb_approver_core::session::Session`, and this file carries out its effects
//! (notifications, decisions, the window) and wires up the desktop (tray, presence, sleep, updates).

use crate::desktop::{self, SavedBroker};
use crate::secret::SecretStore;
use crate::tray::{self, HostEvent, TrayAction, TrayHost};
use crate::window::Ui;
use adw::prelude::*;
use asb_approver_core::api::ApiClient;
use asb_approver_core::applog::AppLog;
use asb_approver_core::feed::{FeedEvent, PendingFeed};
use asb_approver_core::http::{Transport, UreqTransport};
use asb_approver_core::link::{self, Probe};
use asb_approver_core::oidc::{self, OidcClient};
use asb_approver_core::pkce::{random_url_safe, Pkce};
use asb_approver_core::presence::{BeatSender, Gate, IDLE_LIMIT};
use asb_approver_core::session::{Effect, Phase, Session, Settled};
use asb_approver_core::store::TokenStore;
use asb_approver_core::{text, update, DecideResult, Decision, Error, PendingRequest, Reviewed};
use async_channel::Sender;
use gtk::{gio, glib};
use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::rc::Rc;
use std::sync::Arc;

/// The repository whose releases are checked for updates (a fork sets its own at build time).
const UPDATE_REPO: &str = match option_env!("ASB_UPDATE_REPO") {
    Some(r) => r,
    None => "rgregg/agent-secret-broker",
};

/// Messages from worker threads (and the tray) to the main thread.
pub enum Msg {
    Feed(u64, FeedEvent),
    Decided {
        gen: u64,
        id: String,
        from_window: bool,
        result: Result<DecideResult, Error>,
    },
    SessionLoaded {
        gen: u64,
        saved: SavedBroker,
        oidc: Arc<OidcClient>,
    },
    SignInPrepared {
        attempt: u64,
        result: Result<SavedBroker, String>,
    },
    /// The typed address is not the client API: ask the approval site there where it is.
    LinkNeeded {
        attempt: u64,
        site: String,
    },
    SignInDone {
        attempt: u64,
        result: Result<(SavedBroker, Arc<OidcClient>), String>,
    },
    UpdateChecked {
        manual: bool,
        result: Result<String, Error>,
    },
    /// A tray click, with the host's XDG activation token (if any) for raising the window.
    Tray(TrayAction, Option<String>),
    TrayHost(HostEvent),
    /// "Turn YOLO mode off" finished (`Ok(was_on)`), from the session `gen`.
    YoloOff {
        gen: u64,
        result: Result<bool, Error>,
    },
    /// "Revoke" on a timed approval finished (`Ok(ended)`), from the session `gen`.
    GrantRevoked {
        gen: u64,
        result: Result<bool, Error>,
    },
    /// The broker's config, fetched again at launch for its `web_url` (a broker updated since sign-in).
    WebUrl {
        broker_url: String,
        web_url: Option<String>,
    },
}

/// The signed-in session's moving parts.
struct Live {
    oidc: Arc<OidcClient>,
    feed: PendingFeed,
    beats: Option<BeatSender>,
    gate: Gate,
}

/// Waiting for the approval site to hand the client API URL back (`asb-approver://link?...`).
struct PendingLink {
    attempt: u64,
    state: String,
    /// The typed address, which turned out to be the approval site.
    site: String,
}

struct PendingSignIn {
    attempt: u64,
    saved: SavedBroker,
    pkce: Pkce,
    state: String,
}

#[derive(Default)]
pub struct UpdateState {
    /// A newer release's version.
    pub available: Option<String>,
    /// The answer to "Check for Updates" (up to date, failed, development build).
    pub message: Option<String>,
}

pub struct Inner {
    pub app: adw::Application,
    tx: Sender<Msg>,
    transport: Arc<UreqTransport>,
    store: Arc<SecretStore>,
    pub device: String,
    pub session: RefCell<Session>,
    live: RefCell<Option<Live>>,
    /// Counts sessions; messages from an older one are dropped.
    gen: Cell<u64>,
    pub settings: RefCell<desktop::Settings>,
    pub signing_in: Cell<bool>,
    pub waiting_for_browser: Cell<bool>,
    /// The browser is on the approval site's link page, not the identity provider.
    pub linking: Cell<bool>,
    pub sign_in_error: RefCell<Option<String>>,
    pending: RefCell<Option<PendingSignIn>>,
    pending_link: RefCell<Option<PendingLink>>,
    attempt: Cell<u64>,
    ui: RefCell<Option<Ui>>,
    /// Banners this run posted and has not withdrawn.
    shown: RefCell<HashSet<String>>,
    /// The app's own log (`~/.local/state/asb-approver/approver.log`): ids and outcomes, never tokens.
    pub log: Arc<AppLog>,
    tray: RefCell<Option<tray::Handle>>,
    pub tray_host: Cell<TrayHost>,
    pub autostart_error: RefCell<Option<String>>,
    pub update: RefCell<UpdateState>,
    pub notifications: desktop::NotificationSettings,
    session_bus: Option<gio::DBusConnection>,
    subscriptions: RefCell<Vec<gio::SignalSubscription>>,
    hold: RefCell<Option<gio::ApplicationHoldGuard>>,
    start_hidden: Cell<bool>,
    presence_busy: Cell<bool>,
    /// A tick was asked for (a lock signal, say) while one was running: run another when it finishes.
    presence_again: Cell<bool>,
}

#[derive(Clone)]
pub struct App(Rc<Inner>);

impl std::ops::Deref for App {
    type Target = Inner;
    fn deref(&self) -> &Inner {
        &self.0
    }
}

fn spawn_worker(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .name("asb-worker".into())
        .spawn(f)
        .expect("spawn a worker thread");
}

/// The identity provider's endpoints for a client API that answered `config`.
fn prepare(
    broker_url: String,
    config: asb_approver_core::ApproverConfig,
    site_url: Option<String>,
    transport: &dyn Transport,
) -> Result<SavedBroker, String> {
    let endpoints = oidc::discover(&config.issuer, transport).map_err(|e| text::describe(&e))?;
    Ok(SavedBroker {
        broker_url,
        config,
        endpoints,
        site_url,
    })
}

/// Hooks the app up: called once, before `run`.
pub fn setup(application: &adw::Application, start_hidden: bool) {
    let cell: Rc<RefCell<Option<App>>> = Rc::new(RefCell::new(None));
    let c = cell.clone();
    application.connect_startup(move |a| {
        let app = App::new(a, start_hidden);
        app.startup();
        *c.borrow_mut() = Some(app);
    });
    let c = cell.clone();
    application.connect_activate(move |_| {
        if let Some(app) = c.borrow().as_ref() {
            if app.start_hidden.replace(false) {
                return; // started at login: stay in the tray
            }
            app.present();
        }
    });
    let c = cell;
    application.connect_open(move |_, files, _| {
        if let Some(app) = c.borrow().as_ref() {
            app.start_hidden.set(false);
            for f in files {
                let uri = f.uri();
                if oidc::is_callback(&uri) {
                    app.callback(&uri);
                } else if link::is_link(&uri) {
                    app.link(&uri);
                }
            }
        }
    });
    // Quitting leaves banners on screen (as on macOS): a button pressed on one later starts the app over D-Bus,
    // and the action is checked against the first page before anything is sent.
}

impl App {
    fn new(application: &adw::Application, start_hidden: bool) -> App {
        let (tx, rx) = async_channel::unbounded();
        let inner = Inner {
            app: application.clone(),
            tx,
            transport: Arc::new(UreqTransport::new()),
            store: Arc::new(SecretStore::default()),
            device: desktop::device_label(),
            session: RefCell::new(Session::new()),
            live: RefCell::new(None),
            gen: Cell::new(0),
            settings: RefCell::new(desktop::Settings::load()),
            signing_in: Cell::new(false),
            waiting_for_browser: Cell::new(false),
            linking: Cell::new(false),
            sign_in_error: RefCell::new(None),
            pending: RefCell::new(None),
            pending_link: RefCell::new(None),
            attempt: Cell::new(0),
            ui: RefCell::new(None),
            shown: RefCell::new(HashSet::new()),
            log: Arc::new(AppLog::open_default()),
            tray: RefCell::new(None),
            tray_host: Cell::new(TrayHost::Starting),
            autostart_error: RefCell::new(None),
            update: RefCell::new(UpdateState::default()),
            notifications: desktop::NotificationSettings::new(),
            session_bus: gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE).ok(),
            subscriptions: RefCell::new(Vec::new()),
            hold: RefCell::new(None),
            start_hidden: Cell::new(start_hidden),
            presence_busy: Cell::new(false),
            presence_again: Cell::new(false),
        };
        let app = App(Rc::new(inner));
        let a = app.clone();
        glib::spawn_future_local(async move {
            while let Ok(m) = rx.recv().await {
                a.handle_msg(m);
            }
        });
        app
    }

    fn startup(&self) {
        // Keep running with the window closed: the tray and the banners are the app.
        *self.hold.borrow_mut() = Some(self.app.hold());
        crate::window::install_css();
        self.install_actions();

        let a = self.clone();
        self.notifications.connect_changed(move || {
            a.presence_tick();
            a.refresh();
        });
        if let Some(bus) = &self.session_bus {
            let a = self.clone();
            self.subscriptions
                .borrow_mut()
                .push(desktop::on_lock_changed(bus, move |_| a.presence_tick()));
        }
        if let Ok(system) = gio::bus_get_sync(gio::BusType::System, gio::Cancellable::NONE) {
            let a = self.clone();
            self.subscriptions
                .borrow_mut()
                .push(desktop::on_sleep(&system, move |sleeping| {
                    a.on_sleep(sleeping)
                }));
        }

        *self.ui.borrow_mut() = Some(Ui::build(self));
        let handle = tray::spawn(tray::Tray {
            tx: self.tx.clone(),
            pending: 0,
            signed_in: false,
            autostart: desktop::autostart_enabled(),
            update: None,
            open_broker: self.web_url().is_some(),
            yolo: None,
        });
        // Through the channel, after any `Offline` ksni sent while starting.
        let _ = self.tx.try_send(Msg::TrayHost(if handle.is_some() {
            HostEvent::Started
        } else {
            HostEvent::Failed
        }));
        *self.tray.borrow_mut() = handle;

        let a = self.clone();
        glib::timeout_add_seconds_local(
            asb_approver_core::presence::INTERVAL.as_secs() as u32,
            move || {
                a.presence_tick();
                glib::ControlFlow::Continue
            },
        );
        // Request ages ("3 min ago") in an open window.
        let a = self.clone();
        glib::timeout_add_seconds_local(30, move || {
            if a.window_visible() {
                a.refresh();
            }
            glib::ControlFlow::Continue
        });
        if !update::is_dev(update::current_version()) {
            let a = self.clone();
            glib::timeout_add_seconds_local_once(60, move || a.check_updates(false));
            let a = self.clone();
            glib::timeout_add_seconds_local(24 * 3600, move || {
                a.check_updates(false);
                glib::ControlFlow::Continue
            });
        }
        self.launch();
    }

    fn install_actions(&self) {
        let decide = gio::SimpleAction::new(
            "banner-decide",
            Some(glib::VariantTy::new("(sss)").unwrap()),
        );
        let a = self.clone();
        decide.connect_activate(move |_, param| {
            // (request id, action id, the review digest the main button was posted with or "")
            let Some((id, action, digest)) =
                param.and_then(|p| p.get::<(String, String, String)>())
            else {
                return;
            };
            // Only the buttons a banner can carry (Approve or "Allow for N min", and Deny); anything else is
            // ignored. The session checks it against the request's quick prompt now.
            if let Some(d @ (Decision::Approve | Decision::Deny | Decision::Grant(..))) =
                Decision::from_action_id(&action)
            {
                let digest = (!digest.is_empty()).then_some(digest.as_str());
                let fx = a.session.borrow_mut().decide_from_banner(&id, d, digest);
                a.apply(fx);
            }
        });
        self.app.add_action(&decide);

        let focus = gio::SimpleAction::new("focus", Some(glib::VariantTy::STRING));
        let a = self.clone();
        focus.connect_activate(move |_, param| {
            let Some(id) = param.and_then(|p| p.get::<String>()) else {
                return;
            };
            let fx = a.session.borrow_mut().focus(&id);
            a.apply(fx);
        });
        self.app.add_action(&focus);

        // "Open to enter value" on a banner: the entry page of a request this app still lists (the URL comes from
        // the broker's page, never from the notification).
        let entry = gio::SimpleAction::new("open-entry", Some(glib::VariantTy::STRING));
        let a = self.clone();
        entry.connect_activate(move |_, param| {
            let Some(id) = param.and_then(|p| p.get::<String>()) else {
                return;
            };
            let req = a
                .session
                .borrow()
                .requests
                .iter()
                .find(|r| r.id == id)
                .cloned();
            match req {
                Some(r) => a.open_entry(&r),
                None => {
                    let fx = a.session.borrow_mut().focus(&id);
                    a.apply(fx);
                }
            }
        });
        self.app.add_action(&entry);

        let show = gio::SimpleAction::new("show", None);
        let a = self.clone();
        show.connect_activate(move |_, _| a.present());
        self.app.add_action(&show);
    }

    // ---- Launch and sign-in ----

    /// A stored session is loaded from the keyring on a worker; banner actions queue until its first page.
    fn launch(&self) {
        let saved = self.settings.borrow().saved.clone();
        // settings.json is re-checked like typed input: an https (or loopback) broker and https endpoints.
        let saved = saved.filter(|s| {
            // Exactly what parse_broker_url would produce: no user info, query or fragment slipped in by hand.
            text::parse_broker_url(&s.broker_url).as_deref() == Ok(s.broker_url.as_str())
                && oidc::is_https(&s.endpoints.authorization_endpoint)
                && oidc::is_https(&s.endpoints.token_endpoint)
        });
        let Some(saved) = saved else {
            let fx = self.session.borrow_mut().no_session();
            self.apply(fx);
            return;
        };
        self.refresh_web_url(&saved.broker_url);
        self.session.borrow_mut().installed();
        let gen = self.next_gen();
        let (tx, store, transport) = (self.tx.clone(), self.store.clone(), self.transport.clone());
        spawn_worker(move || {
            let oidc = Arc::new(OidcClient::new(
                saved.config.clone(),
                saved.endpoints.clone(),
                store,
                transport,
                oidc::system_clock(),
            ));
            let _ = tx.send_blocking(Msg::SessionLoaded { gen, saved, oidc });
        });
        self.refresh();
    }

    fn next_gen(&self) -> u64 {
        self.gen.set(self.gen.get() + 1);
        self.gen.get()
    }

    /// Builds the feed and presence for a session and starts them.
    fn install(&self, saved: &SavedBroker, oidc: Arc<OidcClient>) {
        let gen = self.next_gen();
        // Naming the device on the long poll lets the broker count this app's presence (only a polling app's can
        // keep the phone's notification back).
        let api = Arc::new(
            ApiClient::new(&saved.broker_url, oidc.clone(), self.transport.clone())
                .with_device(&self.device),
        );
        let tx = self.tx.clone();
        let feed = PendingFeed::new(
            api.clone(),
            25,
            Arc::new(move |e| {
                let _ = tx.send_blocking(Msg::Feed(gen, e));
            }),
        );
        let device = self.device.clone();
        let beats = BeatSender::new(move |active| {
            // Best effort: a lapsed beat only means a push may be sent.
            let _ = api.presence(active, &device);
        });
        {
            let mut s = self.session.borrow_mut();
            s.installed();
            s.signed_in();
        }
        feed.start();
        *self.live.borrow_mut() = Some(Live {
            oidc,
            feed,
            beats: Some(beats),
            gate: Gate::default(),
        });
        self.presence_tick();
    }

    pub fn begin_sign_in(&self, typed: &str) {
        if self.signing_in.get() {
            return;
        }
        *self.sign_in_error.borrow_mut() = None;
        let url = match text::parse_broker_url(typed) {
            Ok(u) => u,
            Err(p) => {
                *self.sign_in_error.borrow_mut() = Some(text::broker_url_problem_text(p).into());
                self.refresh();
                return;
            }
        };
        {
            let mut s = self.settings.borrow_mut();
            s.broker_url_text = typed.trim().to_string();
            s.store();
        }
        self.signing_in.set(true);
        let attempt = self.attempt.get() + 1;
        self.attempt.set(attempt);
        let (tx, store, transport) = (self.tx.clone(), self.store.clone(), self.transport.clone());
        spawn_worker(move || {
            // The typed address is tried as the client API first; anything that answers like the approval site
            // instead (a sign-in proxy's redirect, an HTML page) is asked where the client API is.
            let probed = store.check().and_then(|_| {
                link::probe(&url, transport.as_ref()).map_err(|e| text::describe_config_error(&e))
            });
            let msg = match probed {
                Ok(Probe::NotApi) => Msg::LinkNeeded { attempt, site: url },
                Ok(Probe::Api(config)) => Msg::SignInPrepared {
                    attempt,
                    result: prepare(url, config, None, transport.as_ref()),
                },
                Err(e) => Msg::SignInPrepared {
                    attempt,
                    result: Err(e),
                },
            };
            let _ = tx.send_blocking(msg);
        });
        self.refresh();
    }

    /// Opens the approval site's link page; the browser comes back with `asb-approver://link?...`.
    fn link_needed(&self, attempt: u64, site: String) {
        if attempt != self.attempt.get() || !self.signing_in.get() {
            return;
        }
        let state = random_url_safe(32);
        let url = link::link_url(&site, &state);
        *self.pending_link.borrow_mut() = Some(PendingLink {
            attempt,
            state,
            site,
        });
        self.waiting_for_browser.set(true);
        self.linking.set(true);
        let a = self.clone();
        gtk::UriLauncher::new(&url).launch(
            self.window().as_ref(),
            gio::Cancellable::NONE,
            move |r| {
                if r.is_err() && a.attempt.get() == attempt {
                    *a.sign_in_error.borrow_mut() = Some(
                        "Couldn't open your web browser to find the broker's client API.".into(),
                    );
                    a.cancel_sign_in();
                }
            },
        );
        self.refresh();
    }

    /// The approval site handed back `asb-approver://link?state=...&api_url=...`.
    fn link(&self, uri: &str) {
        let state = match self.pending_link.borrow().as_ref() {
            Some(p) => p.state.clone(),
            None => return, // not a lookup this app run started
        };
        let api_url = match link::api_url(uri, &state) {
            Ok(u) => u,
            // Not the answer to our request (an old browser tab, another program, a web page): wait on.
            Err(Error::StateMismatch) => return,
            Err(e) => {
                *self.sign_in_error.borrow_mut() = Some(text::describe(&e));
                self.cancel_sign_in();
                self.present();
                return;
            }
        };
        let Some(p) = self.pending_link.borrow_mut().take() else {
            return;
        };
        self.waiting_for_browser.set(false);
        self.linking.set(false);
        // The field and settings.json keep the typed address until this URL has answered as the client API
        // (`sign_in_prepared`) and the sign-in has finished (`SignInDone` stores the settings).
        self.present();
        let (tx, transport, attempt) = (self.tx.clone(), self.transport.clone(), p.attempt);
        let site = Some(p.site);
        spawn_worker(move || {
            // The URL must answer as the client API itself: no second lookup.
            let result = ApiClient::fetch_config(&api_url, transport.as_ref())
                .map_err(|e| text::describe_config_error(&e))
                .and_then(|config| prepare(api_url, config, site, transport.as_ref()));
            let _ = tx.send_blocking(Msg::SignInPrepared { attempt, result });
        });
        self.refresh();
    }

    pub fn cancel_sign_in(&self) {
        *self.pending.borrow_mut() = None;
        *self.pending_link.borrow_mut() = None;
        self.linking.set(false);
        self.attempt.set(self.attempt.get() + 1);
        self.signing_in.set(false);
        self.waiting_for_browser.set(false);
        self.refresh();
    }

    fn sign_in_prepared(&self, attempt: u64, result: Result<SavedBroker, String>) {
        if attempt != self.attempt.get() || !self.signing_in.get() {
            return;
        }
        let saved = match result {
            Ok(s) => s,
            Err(e) => {
                self.signing_in.set(false);
                *self.sign_in_error.borrow_mut() = Some(e);
                self.refresh();
                return;
            }
        };
        // The URL answered as the client API: from now on the field shows it (a looked-up one included), and the
        // next sign-in starts there. It is written to settings.json only when the sign-in succeeds.
        self.settings.borrow_mut().broker_url_text =
            saved.broker_url.trim_end_matches('/').to_string();
        let pkce = Pkce::generate();
        let state = random_url_safe(32);
        let url = oidc::authorize_url(&saved.config, &saved.endpoints, &state, &pkce);
        *self.pending.borrow_mut() = Some(PendingSignIn {
            attempt,
            saved,
            pkce,
            state,
        });
        self.waiting_for_browser.set(true);
        let a = self.clone();
        gtk::UriLauncher::new(&url).launch(
            self.window().as_ref(),
            gio::Cancellable::NONE,
            move |r| {
                if r.is_err() && a.attempt.get() == attempt {
                    *a.sign_in_error.borrow_mut() =
                        Some("Couldn't open your web browser to sign in.".into());
                    a.cancel_sign_in();
                }
            },
        );
        self.refresh();
    }

    /// The browser handed back `asb-approver://callback?...`.
    fn callback(&self, uri: &str) {
        let state = match self.pending.borrow().as_ref() {
            Some(p) => p.state.clone(),
            None => return, // not a sign-in this app run started
        };
        let code = match oidc::authorization_code(uri, &state) {
            Ok(c) => c,
            // Not the answer to our request (an old browser tab, another program): the sign-in goes on.
            Err(Error::StateMismatch) => return,
            Err(e) => {
                self.pending.borrow_mut().take();
                self.waiting_for_browser.set(false);
                self.signing_in.set(false);
                *self.sign_in_error.borrow_mut() = Some(text::describe(&e));
                self.present();
                self.refresh();
                return;
            }
        };
        let Some(p) = self.pending.borrow_mut().take() else {
            return;
        };
        self.waiting_for_browser.set(false);
        self.present();
        // Only now end the previous session: a cancelled sign-in leaves it alone. Its tokens are cleared on the
        // same worker, before the new ones are stored.
        let old = self.end_live(false);
        let fx = self.session.borrow_mut().sign_out();
        self.apply(fx);
        let (tx, store, transport) = (self.tx.clone(), self.store.clone(), self.transport.clone());
        let attempt = p.attempt;
        spawn_worker(move || {
            if let Some(o) = old {
                o.sign_out();
            }
            let oidc = OidcClient::new(
                p.saved.config.clone(),
                p.saved.endpoints.clone(),
                store,
                transport,
                oidc::system_clock(),
            );
            let result = oidc
                .exchange(&code, &p.pkce)
                .map(|_| (p.saved, Arc::new(oidc)))
                .map_err(|e| text::describe(&e));
            let _ = tx.send_blocking(Msg::SignInDone { attempt, result });
        });
        self.refresh();
    }

    pub fn sign_out(&self) {
        self.log.line("session: signed out by the user");
        let was_in = self.session.borrow().phase != Phase::SignedOut;
        match self.end_live(was_in) {
            Some(o) => spawn_worker(move || o.sign_out()),
            // No running session (it ended with "Sign in again", say): still make sure nothing is left in the
            // keyring.
            None => {
                let store = self.store.clone();
                spawn_worker(move || store.clear());
            }
        }
        let fx = self.session.borrow_mut().sign_out();
        self.apply(fx);
    }

    /// Stops the session's feed and presence (sending `active: false` first when asked) and returns its OIDC
    /// client, so the caller can forget its tokens.
    fn end_live(&self, send_inactive: bool) -> Option<Arc<OidcClient>> {
        self.next_gen();
        let mut live = self.live.borrow_mut().take()?;
        live.feed.stop();
        if let Some(b) = live.beats.take() {
            if send_inactive {
                b.enqueue(false); // after any beat in flight; then the sender's thread ends
            } else {
                b.clear();
            }
        }
        Some(live.oidc)
    }

    // ---- Messages and effects ----

    fn handle_msg(&self, m: Msg) {
        match m {
            Msg::Feed(gen, e) => {
                if gen == self.gen.get() {
                    let was = self.session.borrow().phase;
                    match &e {
                        FeedEvent::Unreachable if was != Phase::Unreachable => {
                            self.log.line("feed: cannot reach the broker; retrying")
                        }
                        FeedEvent::Page(_) if was == Phase::Unreachable => {
                            self.log.line("feed: broker reachable again")
                        }
                        FeedEvent::SignInRequired => {
                            self.log.line("feed: the broker wants a new sign-in")
                        }
                        _ => {}
                    }
                    let fx = self.session.borrow_mut().handle(e);
                    self.apply(fx);
                }
            }
            Msg::Decided {
                gen,
                id,
                from_window,
                result,
            } => {
                if gen == self.gen.get() {
                    if let Err(e) = &result {
                        self.log
                            .line(&format!("decision on {id} failed: {}", text::describe(e)));
                    }
                    let fx = self
                        .session
                        .borrow_mut()
                        .decision_done(&id, from_window, result);
                    self.apply(fx);
                }
            }
            Msg::SessionLoaded { gen, saved, oidc } => {
                if gen != self.gen.get() {
                    return; // a sign-in started meanwhile
                }
                if oidc.is_signed_in() {
                    self.log.line("session: signed in (stored session)");
                    self.install(&saved, oidc);
                    self.refresh();
                } else {
                    self.log.line("session: signed out");
                    let fx = self.session.borrow_mut().no_session();
                    self.apply(fx);
                }
            }
            Msg::SignInPrepared { attempt, result } => self.sign_in_prepared(attempt, result),
            Msg::LinkNeeded { attempt, site } => self.link_needed(attempt, site),
            Msg::SignInDone { attempt, result } => {
                if attempt != self.attempt.get() {
                    return;
                }
                self.signing_in.set(false);
                match result {
                    Ok((saved, oidc)) => {
                        {
                            let mut s = self.settings.borrow_mut();
                            s.saved = Some(saved.clone());
                            s.store();
                        }
                        *self.sign_in_error.borrow_mut() = None;
                        self.log.line("session: signed in");
                        self.install(&saved, oidc);
                    }
                    Err(e) => {
                        self.log.line(&format!("session: sign-in failed: {e}"));
                        *self.sign_in_error.borrow_mut() = Some(e);
                    }
                }
                self.refresh();
            }
            Msg::UpdateChecked { manual, result } => self.update_checked(manual, result),
            Msg::YoloOff { gen, result } => {
                if gen == self.gen.get() {
                    self.session.borrow_mut().decide_error = match result {
                        Ok(_) => None,
                        Err(_) => Some(text::YOLO_OFF_FAILED.into()),
                    };
                    self.refresh();
                }
            }
            Msg::GrantRevoked { gen, result } => {
                if gen == self.gen.get() {
                    // gone already (expired, or revoked elsewhere) is not an error: the list follows the broker
                    self.session.borrow_mut().decide_error = match result {
                        Ok(_) => None,
                        Err(_) => Some(text::GRANT_REVOKE_FAILED.into()),
                    };
                    self.refresh();
                }
            }
            Msg::WebUrl {
                broker_url,
                web_url,
            } => {
                let changed = {
                    let mut s = self.settings.borrow_mut();
                    match s.saved.as_mut() {
                        Some(saved)
                            if saved.broker_url == broker_url
                                && saved.config.web_url != web_url =>
                        {
                            saved.config.web_url = web_url;
                            s.store();
                            true
                        }
                        _ => false,
                    }
                };
                if changed {
                    self.refresh();
                }
            }
            Msg::Tray(action, token) => match action {
                TrayAction::Open => self.present_activated(token.as_deref()),
                TrayAction::ToggleAutostart => self.set_autostart(!desktop::autostart_enabled()),
                TrayAction::CheckForUpdates => {
                    if self.update.borrow().available.is_some() {
                        self.present_activated(token.as_deref());
                    } else {
                        self.check_updates(true);
                    }
                }
                TrayAction::OpenBroker => self.open_broker(),
                TrayAction::YoloOff => self.yolo_off(),
                TrayAction::Quit => self.quit(),
            },
            Msg::TrayHost(event) => {
                self.tray_host.set(self.tray_host.get().next(event));
                self.refresh();
            }
        }
    }

    pub fn apply(&self, fx: Vec<Effect>) {
        for e in fx {
            match e {
                Effect::Post(r) => self.post(&r),
                Effect::Withdraw(ids) => {
                    for id in ids {
                        self.app.withdraw_notification(&id);
                        self.shown.borrow_mut().remove(&id);
                    }
                }
                Effect::WithdrawAll => self.withdraw_all(),
                Effect::Settle(st) => self.settle(&st),
                Effect::Send {
                    id,
                    decision,
                    from_window,
                    reviewed,
                    choices,
                } => self.send(id, decision, from_window, reviewed, choices),
                Effect::StopFeed => {
                    // The session is over (the OIDC client already forgot its tokens, keyring included): stop
                    // polling and presence.
                    if let Some(mut live) = self.live.borrow_mut().take() {
                        live.feed.stop();
                        if let Some(b) = live.beats.take() {
                            b.clear();
                        }
                    }
                }
                Effect::CloseWindow => {
                    if let Some(w) = self.window() {
                        w.set_visible(false);
                    }
                }
                Effect::PresentWindow => self.present(),
            }
        }
        self.refresh();
    }

    fn send(
        &self,
        id: String,
        decision: Decision,
        from_window: bool,
        reviewed: Option<Reviewed>,
        choices: Option<serde_json::Map<String, serde_json::Value>>,
    ) {
        let Some(feed) = self.live.borrow().as_ref().map(|l| l.feed.clone()) else {
            return;
        };
        let (gen, tx, device) = (self.gen.get(), self.tx.clone(), self.device.clone());
        spawn_worker(move || {
            let result = feed.decide(&id, decision, &device, reviewed.as_ref(), choices.as_ref());
            let _ = tx.send_blocking(Msg::Decided {
                gen,
                id,
                from_window,
                result,
            });
        });
    }

    pub fn decide(&self, id: &str, d: Decision) {
        let fx = self.session.borrow_mut().decide_from_window(id, d);
        self.apply(fx);
    }

    /// A timed grant after the user answered yes to both the review's question and the grant's (see
    /// `Session::decide_confirmed`).
    pub fn decide_confirmed(&self, id: &str, d: Decision, digest: &str) {
        let fx = self.session.borrow_mut().decide_confirmed(id, d, digest);
        self.apply(fx);
    }

    /// The window's picks for a request's level-5 choices (see `Session::picks`).
    pub fn picks(&self, id: &str) -> asb_approver_core::choices::ChoicePicks {
        self.session.borrow().picks(id)
    }

    /// What approving request `id` with the window's picks asks and sends (see `Session::approve_pin`).
    pub fn approve_pin(&self, id: &str) -> Option<asb_approver_core::session::ApprovePin> {
        self.session.borrow().approve_pin(id)
    }

    /// An approval after the user answered yes to `pin.questions` (see `Session::approve_asked`).
    pub fn approve_asked(
        &self,
        id: &str,
        digest: &str,
        pin: &asb_approver_core::session::ApprovePin,
    ) {
        let fx = self.session.borrow_mut().approve_asked(id, digest, pin);
        self.apply(fx);
    }

    /// The window's picks for a request's level-5 choices changed (see `Session::set_picks`).
    pub fn set_picks(&self, id: &str, picks: asb_approver_core::choices::ChoicePicks) {
        self.session.borrow_mut().set_picks(id, picks);
    }

    pub fn toggle_expanded(&self, id: &str) {
        self.session.borrow_mut().toggle_expanded(id);
        self.refresh();
    }

    // ---- Notifications ----

    /// A banner (design v2): title the credential, body "<Risk> risk · <machine>" and what the agent is trying to do
    /// (`text::banner_title` / `banner_body`, a review's question first when the main button answers one), and the
    /// broker's quick prompt as its buttons: the main one ("Allow for 30 min", Approve, or Open to enter value),
    /// Deny, and More options (the window on the request). Clicking it opens the window on the request too. No
    /// password or other check is asked before an approval (Ryan, 2026-12-30).
    ///
    /// An approval prompt is someone waiting on you, so it is posted at `Urgent` priority: GNOME shows it
    /// even with Do Not Disturb on. Then the broker is told it was posted (a display ack, `linux_alert`), which is
    /// what lets it keep the phone's notification back while you are here.
    fn post(&self, r: &PendingRequest) {
        let n = gio::Notification::new(&text::banner_title(r));
        n.set_body(Some(&text::banner_body(r)));
        n.set_priority(gio::NotificationPriority::Urgent);
        n.set_default_action_and_target_value("app.focus", Some(&r.id.to_variant()));
        if text::quick_main(r) == Some(text::QuickMain::EnterValue) {
            n.add_button_with_target_value(
                text::ENTER_VALUE,
                "app.open-entry",
                Some(&r.id.to_variant()),
            );
        }
        // the main button answers the review it is posted with (its digest checked again when pressed)
        let digest = text::quick_reviewed(r)
            .map(|v| v.digest)
            .unwrap_or_default();
        for d in text::banner_buttons(r) {
            let digest = if d == Decision::Deny {
                String::new()
            } else {
                digest.clone()
            };
            n.add_button_with_target_value(
                &text::banner_label(d),
                "app.banner-decide",
                Some(&(r.id.clone(), d.action_id(), digest).to_variant()),
            );
        }
        n.add_button_with_target_value(text::MORE_OPTIONS, "app.focus", Some(&r.id.to_variant()));
        self.app.send_notification(Some(&r.id), &n);
        self.shown.borrow_mut().insert(r.id.clone());
        let alert = asb_approver_core::presence::linux_alert(
            self.notifications.available(),
            self.notifications.app_banners_allowed(),
            self.notifications.do_not_disturb(),
        );
        self.log
            .line(&format!("banner posted for {} ({})", r.id, alert.as_str()));
        if let Some(api) = self.live.borrow().as_ref().map(|l| l.feed.api().clone()) {
            let (id, device, log) = (r.id.clone(), self.device.clone(), self.log.clone());
            // Best effort: without the ack the broker sends the push after a few seconds.
            spawn_worker(move || {
                if !asb_approver_core::presence::ack_posted(&api, &id, &device, alert) {
                    log.line(&format!("display ack for {id} not delivered"));
                }
            });
        }
    }

    /// The request behind a banner settled without a decision from this app: the banner now says how it ended
    /// ("Expired: ...", "Approved elsewhere: ..."), with no buttons and at normal priority, instead of vanishing.
    fn settle(&self, st: &Settled) {
        let n = gio::Notification::new(&st.title);
        n.set_body(Some(&st.body));
        n.set_priority(gio::NotificationPriority::Normal);
        n.set_default_action_and_target_value("app.focus", Some(&st.id.to_variant()));
        self.app.send_notification(Some(&st.id), &n);
        self.shown.borrow_mut().insert(st.id.clone());
        self.log
            .line(&format!("{} settled: {}", st.id, st.outcome.label()));
        if !st.outcome.missed() {
            // Decided elsewhere: nothing left to do here, so the note goes away instead of staying on the lock
            // screen. Only an expired one stays (and is listed under Missed).
            let (a, id) = (self.clone(), st.id.clone());
            glib::timeout_add_seconds_local_once(
                asb_approver_core::session::SETTLED_NOTE_S,
                move || {
                    if a.shown.borrow_mut().remove(&id) {
                        a.app.withdraw_notification(&id);
                    }
                },
            );
        }
    }

    pub fn clear_missed(&self) {
        self.session.borrow_mut().clear_missed();
        self.refresh();
    }

    fn withdraw_all(&self) {
        for id in self.shown.borrow_mut().drain() {
            self.app.withdraw_notification(&id);
        }
    }

    // ---- Presence ----

    /// Present means: this app's banners pop up (allowed in Settings, Do Not Disturb off), the screen is not
    /// locked, and there was keyboard or mouse input in the last 2 minutes. Anything unreadable means away.
    pub fn presence_tick(&self) {
        if self.live.borrow().is_none() || self.session.borrow().phase == Phase::SignedOut {
            return;
        }
        if self.presence_busy.get() {
            self.presence_again.set(true);
            return;
        }
        let allowed = self.notifications.available()
            && self.notifications.app_banners_allowed()
            && !self.notifications.do_not_disturb();
        let bus = self.session_bus.clone();
        self.presence_busy.set(true);
        let a = self.clone();
        glib::spawn_future_local(async move {
            let active = match (allowed, &bus) {
                (true, Some(bus)) => {
                    let locked = desktop::screen_locked(bus).await;
                    let idle = desktop::idle_ms(bus).await;
                    locked == Some(false)
                        && idle.is_some_and(|ms| ms < IDLE_LIMIT.as_millis() as u64)
                }
                _ => false,
            };
            a.presence_busy.set(false);
            if a.session.borrow().phase != Phase::SignedOut {
                if let Some(live) = a.live.borrow_mut().as_mut() {
                    if let (Some(beat), Some(b)) = (live.gate.tick(active), live.beats.as_ref()) {
                        b.enqueue(beat);
                    }
                }
            }
            if a.presence_again.replace(false) {
                a.presence_tick();
            }
        });
    }

    fn on_sleep(&self, sleeping: bool) {
        let mut live = self.live.borrow_mut();
        let Some(l) = live.as_mut() else { return };
        if sleeping {
            l.feed.stop();
            // Away from now on, so the push need not wait out the broker's presence TTL. The next tick
            // after waking decides again.
            if let (Some(beat), Some(b)) = (l.gate.tick(false), l.beats.as_ref()) {
                b.enqueue(beat);
            }
        } else if self.session.borrow().phase != Phase::SignedOut {
            // Resume at once rather than waiting out a backoff from the dead connection.
            l.feed.start();
        }
    }

    // ---- Updates ----

    pub fn check_updates(&self, manual: bool) {
        let current = update::current_version();
        if update::is_dev(current) {
            if manual {
                self.update.borrow_mut().message =
                    Some("This is a development build: it doesn't check for updates.".into());
                self.present();
            }
            return;
        }
        let (tx, transport) = (self.tx.clone(), self.transport.clone());
        spawn_worker(move || {
            let result = update::latest_tag(UPDATE_REPO, transport.as_ref() as &dyn Transport);
            let _ = tx.send_blocking(Msg::UpdateChecked { manual, result });
        });
    }

    fn update_checked(&self, manual: bool, result: Result<String, Error>) {
        let current = update::current_version();
        match result {
            Ok(tag) if update::is_newer(&tag, current) => {
                let version = tag.trim_start_matches('v').to_string();
                {
                    let mut u = self.update.borrow_mut();
                    u.available = Some(version.clone());
                    u.message = None;
                }
                let announce =
                    self.settings.borrow().announced_version.as_deref() != Some(version.as_str());
                if announce {
                    let n = gio::Notification::new(&format!("ASB Approver {version} is available"));
                    n.set_body(Some(
                        "Install it with Software Updater, or: sudo apt update && sudo apt upgrade",
                    ));
                    n.set_default_action("app.show");
                    self.app.send_notification(Some("update"), &n);
                    let mut s = self.settings.borrow_mut();
                    s.announced_version = Some(version);
                    s.store();
                }
                if manual {
                    self.present();
                }
            }
            Ok(_) => {
                let mut u = self.update.borrow_mut();
                u.available = None;
                if manual {
                    u.message = Some(format!("ASB Approver {current} is up to date."));
                }
            }
            Err(e) => {
                if manual {
                    self.update.borrow_mut().message = Some(format!(
                        "Couldn't check for updates: {}",
                        text::describe(&e)
                    ));
                }
            }
        }
        if manual {
            self.present();
        }
        self.refresh();
    }

    // ---- Window, tray, settings ----

    pub fn set_autostart(&self, on: bool) {
        *self.autostart_error.borrow_mut() = desktop::set_autostart(on).err();
        self.refresh();
    }

    pub fn window(&self) -> Option<adw::ApplicationWindow> {
        self.ui.borrow().as_ref().map(|u| u.window.clone())
    }

    fn window_visible(&self) -> bool {
        self.window().is_some_and(|w| w.is_visible())
    }

    pub fn present(&self) {
        self.refresh();
        if let Some(w) = self.window() {
            w.present();
        }
    }

    /// Presents the window for a tray click. Wayland raises and focuses a window only with the XDG activation
    /// token the click came with; GTK uses it as the startup id for the next present.
    fn present_activated(&self, token: Option<&str>) {
        if let (Some(t), Some(w)) = (token, self.window()) {
            w.set_startup_id(t);
        }
        self.present();
    }

    pub fn quit(&self) {
        self.hold.borrow_mut().take();
        self.app.quit();
    }

    pub fn open_in_browser(&self, r: &PendingRequest) {
        let Some(url) = r.browser_url.as_deref() else {
            return;
        };
        let lower = url.to_ascii_lowercase();
        if !(lower.starts_with("https://") || lower.starts_with("http://")) {
            return;
        }
        gtk::UriLauncher::new(url).launch(self.window().as_ref(), gio::Cancellable::NONE, |_| {});
    }

    /// The broker's web page, if a broker is set up and its address is known.
    pub fn web_url(&self) -> Option<String> {
        self.settings
            .borrow()
            .saved
            .as_ref()
            .and_then(|s| s.web_url())
    }

    /// "Open broker": the broker's web page in the browser, whether or not anything is waiting.
    pub fn open_broker(&self) {
        let Some(url) = self.web_url() else {
            return;
        };
        gtk::UriLauncher::new(&url).launch(self.window().as_ref(), gio::Cancellable::NONE, |_| {});
    }

    /// "Turn YOLO mode off": asks the broker to end it now. Off only: nothing in the app can turn it on.
    pub fn yolo_off(&self) {
        let Some(feed) = self.live.borrow().as_ref().map(|l| l.feed.clone()) else {
            return;
        };
        let (gen, tx) = (self.gen.get(), self.tx.clone());
        spawn_worker(move || {
            let result = feed.yolo_off();
            let _ = tx.send_blocking(Msg::YoloOff { gen, result });
        });
    }

    /// "Revoke" on a timed approval: asks the broker to end it now (audited as revoked by this app's user).
    pub fn revoke_grant(&self, id: &str) {
        let Some(feed) = self.live.borrow().as_ref().map(|l| l.feed.clone()) else {
            return;
        };
        let (gen, tx, id) = (self.gen.get(), self.tx.clone(), id.to_string());
        spawn_worker(move || {
            let result = feed.revoke_grant(&id);
            let _ = tx.send_blocking(Msg::GrantRevoked { gen, result });
        });
    }

    /// The YOLO mode line while the broker reports it on, with the local time it ends.
    pub fn yolo_line(&self) -> Option<String> {
        let s = self.session.borrow();
        if s.phase == Phase::SignedOut {
            return None;
        }
        let until = s.yolo_until?;
        let hm = glib::DateTime::from_unix_local(until)
            .and_then(|d| d.format("%H:%M"))
            .map(|g| g.to_string())
            .unwrap_or_else(|_| "its deadline".into());
        Some(text::yolo_on(&hm))
    }

    /// Asks the broker for its config again, for a `web_url` it reports now but didn't at sign-in. Best effort:
    /// only that field is taken, and only for the broker still saved.
    fn refresh_web_url(&self, broker_url: &str) {
        let (tx, transport, broker_url) = (
            self.tx.clone(),
            self.transport.clone(),
            broker_url.to_string(),
        );
        spawn_worker(move || {
            if let Ok(config) = ApiClient::fetch_config(&broker_url, transport.as_ref()) {
                let _ = tx.send_blocking(Msg::WebUrl {
                    broker_url,
                    web_url: config.web_url,
                });
            }
        });
    }

    /// Opens the approval page where a credential request's value is typed.
    pub fn open_entry(&self, r: &PendingRequest) {
        let Some(url) = r.entry_url.as_deref() else {
            return;
        };
        let lower = url.to_ascii_lowercase();
        if !(lower.starts_with("https://") || lower.starts_with("http://")) {
            return;
        }
        gtk::UriLauncher::new(url).launch(self.window().as_ref(), gio::Cancellable::NONE, |_| {});
    }

    /// Redraws the window and the tray from the current state.
    pub fn refresh(&self) {
        if let Some(ui) = self.ui.borrow().as_ref() {
            ui.update(self);
        }
        let (pending, signed_in) = {
            let s = self.session.borrow();
            (s.requests.len(), s.phase != Phase::SignedOut)
        };
        let autostart = desktop::autostart_enabled();
        let update = self.update.borrow().available.clone();
        let broker = self.web_url().is_some();
        let yolo = self.yolo_line();
        if let Some(t) = self.tray.borrow().as_ref() {
            t.update(move |tray| {
                tray.open_broker = broker;
                tray.yolo = yolo;
                tray.pending = if signed_in { pending } else { 0 };
                tray.signed_in = signed_in;
                tray.autostart = autostart;
                tray.update = update;
            });
        }
    }
}
