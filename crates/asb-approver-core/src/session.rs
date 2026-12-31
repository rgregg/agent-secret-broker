//! The app's state and its rules, as a reducer: feed events, button presses and banner actions go in, the
//! state changes, and the effects the UI must carry out come out. A port of the decision logic of the Mac
//! app's `AppModel`, kept free of GTK so it can be tested.

use crate::choices::{ChoicePicks, PageChoices};
use crate::error::Error;
use crate::feed::FeedEvent;
use crate::models::{DecideResult, Decision, PendingRequest, Reviewed, SettledRequest};
use crate::text;
use std::collections::{HashMap, HashSet, VecDeque};

/// How many missed requests the window keeps.
pub const MAX_MISSED: usize = 20;

/// Seconds a "decided elsewhere" banner stays before it is withdrawn. An expired one stays until dismissed.
pub const SETTLED_NOTE_S: u32 = 10;

/// How a request this app posted a banner for ended, when it was not decided here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Expired,
    ApprovedElsewhere,
    DeniedElsewhere,
    /// Failed, released, or not known (an older broker that does not report `settled`).
    Closed,
}

impl Outcome {
    /// From the broker's `settled` status, or (without one) from the request's expiry time.
    pub fn from_status(status: Option<&str>, expires: f64, now: f64) -> Outcome {
        match status {
            Some("expired") => Outcome::Expired,
            Some("approved") => Outcome::ApprovedElsewhere,
            Some("denied") => Outcome::DeniedElsewhere,
            Some(_) => Outcome::Closed,
            None if expires <= now + 2.0 => Outcome::Expired,
            None => Outcome::Closed,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Outcome::Expired => "Expired",
            Outcome::ApprovedElsewhere => "Approved elsewhere",
            Outcome::DeniedElsewhere => "Denied elsewhere",
            Outcome::Closed => "No longer pending",
        }
    }

    /// Nobody answered it: it goes on the window's missed list.
    pub fn missed(self) -> bool {
        self == Outcome::Expired
    }
}

/// A banner whose request settled without a decision from this app: the banner is replaced by this one
/// (no buttons, normal priority), and an expired one is kept on the missed list.
#[derive(Debug, Clone, PartialEq)]
pub struct Settled {
    pub id: String,
    pub outcome: Outcome,
    /// "Expired: <credentials>".
    pub title: String,
    /// "<credentials> from <client>".
    pub body: String,
    /// Unix seconds, when the app noticed.
    pub at: f64,
}

impl Settled {
    fn of(r: &PendingRequest, outcome: Outcome, at: f64) -> Settled {
        Settled {
            id: r.id.clone(),
            outcome,
            title: format!("{}: {}", outcome.label(), text::credential_line(r)),
            body: text::banner_facts(r), // the facts only: there is no button to answer a question
            at,
        }
    }
}

fn unix_now() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// No session (first run, signed out, or a refresh that failed: "Sign in again").
    SignedOut,
    /// The feed is answering.
    Ready,
    /// The broker could not be reached; the feed keeps retrying with backoff.
    Unreachable,
}

#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)] // a handful per event; boxing buys nothing
pub enum Effect {
    /// Show a banner for this request (its id is the notification id).
    Post(PendingRequest),
    /// Remove these banners.
    Withdraw(Vec<String>),
    /// Remove every banner this app posted.
    WithdrawAll,
    /// Replace this banner with one saying how its request ended (`Settled::title`), without buttons.
    Settle(Settled),
    /// Send this decision (then report back with `decision_done`).
    Send {
        id: String,
        decision: Decision,
        from_window: bool,
        /// The review the user was shown (an approval of a request that has one).
        reviewed: Option<Reviewed>,
        /// The page's other choices picked in the window (level 5; Approve only).
        choices: Option<serde_json::Map<String, serde_json::Value>>,
    },
    /// The session is gone: stop the feed and presence.
    StopFeed,
    /// A window decision settled the last request: close the window.
    CloseWindow,
    /// Show the window (a banner was clicked).
    PresentWindow,
}

/// What a window approval asks and sends (`Session::approve_pin`): the questions, the broker's choices and the
/// picks' `/decide` choices.
#[derive(Debug, Clone, PartialEq)]
pub struct ApprovePin {
    pub questions: Vec<String>,
    choices: Option<crate::choices::PageChoices>,
    wire: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Debug)]
pub struct Session {
    pub phase: Phase,
    /// Pending requests, oldest first, as the broker sent them.
    pub requests: Vec<PendingRequest>,
    /// The session existed and could not be refreshed.
    pub needs_sign_in_again: bool,
    /// The last decision that did not go through (shown at the top of the list).
    pub decide_error: Option<String>,
    /// Rows shown expanded.
    pub expanded: HashSet<String>,
    /// A banner was clicked: the window scrolls to this row.
    pub focused: Option<String>,
    /// Requests with a decision in flight (their buttons are disabled).
    pub busy: HashSet<String>,
    /// YOLO mode's deadline (Unix seconds) while the broker reports it on: every request is approved without
    /// asking. The window and the tray show it, with "Turn YOLO mode off".
    pub yolo_until: Option<i64>,
    /// Active timed approvals the broker reports (soonest to end first), each revocable from the window.
    pub grants: Vec<crate::models::ActiveGrant>,
    /// Whether the app has decided at launch if there is a session.
    launched: bool,
    /// A feed exists (signed in, or a stored session is loading).
    has_feed: bool,
    /// False until the current feed delivers its first page. Banner actions that arrive before then (the app
    /// started by a banner button, or any launch race) wait in `queued` and are checked against that page.
    received_first_page: bool,
    queued: Vec<(String, Decision, Option<String>)>,
    /// Banners this run posted and has not removed.
    posted: HashSet<String>,
    /// Requests that expired with a banner up and nobody answering, newest first (at most `MAX_MISSED`).
    pub missed: VecDeque<Settled>,
    /// The window's picks of the page's other choices (level 5), with the choices they were made from: new choices
    /// from the broker start over.
    picks: HashMap<String, (Option<PageChoices>, ChoicePicks)>,
    /// The clock (tests replace it).
    pub clock: fn() -> f64,
}

impl Default for Session {
    fn default() -> Self {
        Session::new()
    }
}

impl Session {
    pub fn new() -> Session {
        Session {
            phase: Phase::SignedOut,
            requests: Vec::new(),
            needs_sign_in_again: false,
            decide_error: None,
            expanded: HashSet::new(),
            focused: None,
            busy: HashSet::new(),
            yolo_until: None,
            grants: Vec::new(),
            launched: false,
            has_feed: false,
            received_first_page: false,
            queued: Vec::new(),
            posted: HashSet::new(),
            missed: VecDeque::new(),
            picks: HashMap::new(),
            clock: unix_now,
        }
    }

    /// A feed was built for a stored or new session; its first page has not come yet.
    pub fn installed(&mut self) {
        self.launched = true;
        self.has_feed = true;
        self.received_first_page = false;
    }

    /// The stored session (or a new sign-in) is usable: the feed starts.
    pub fn signed_in(&mut self) {
        self.phase = Phase::Ready;
        self.needs_sign_in_again = false;
        self.decide_error = None;
    }

    /// Launch found no session: nothing can decide queued banner actions.
    pub fn no_session(&mut self) -> Vec<Effect> {
        self.launched = true;
        self.has_feed = false;
        self.phase = Phase::SignedOut;
        self.drop_queued()
    }

    /// Sign-out (or the start of a new sign-in replacing the old session): clears the list and banners.
    pub fn end_session(&mut self) -> Vec<Effect> {
        self.has_feed = false;
        let mut fx = self.drop_queued();
        self.requests.clear();
        self.expanded.clear();
        self.busy.clear();
        self.yolo_until = None;
        self.grants.clear();
        self.focused = None;
        self.posted.clear();
        self.picks.clear();
        fx.push(Effect::StopFeed);
        fx.push(Effect::WithdrawAll);
        fx
    }

    /// The user signed out: the missed list goes too (a new sign-in after a lapsed session keeps it).
    pub fn sign_out(&mut self) -> Vec<Effect> {
        let fx = self.end_session();
        self.missed.clear();
        self.needs_sign_in_again = false;
        self.phase = Phase::SignedOut;
        fx
    }

    pub fn handle(&mut self, event: FeedEvent) -> Vec<Effect> {
        let mut fx = Vec::new();
        match event {
            FeedEvent::Page(page) => {
                if self.phase == Phase::SignedOut {
                    return fx;
                }
                let ids: HashSet<String> = page.requests.iter().map(|r| r.id.clone()).collect();
                self.yolo_until = page.yolo.map(|y| y.until);
                self.grants = page.grants;
                // Banners for rows that left, or posted for rows that vanished meanwhile. One this app is deciding
                // is withdrawn; any other says how its request ended instead of vanishing.
                let mut stale: Vec<String> = self
                    .posted
                    .iter()
                    .filter(|id| !ids.contains(*id))
                    .cloned()
                    .collect();
                stale.sort();
                let old = std::mem::replace(&mut self.requests, page.requests);
                let now = (self.clock)();
                let mut gone = Vec::new();
                for id in stale {
                    match old.iter().find(|r| r.id == id) {
                        Some(r) if !self.busy.contains(&id) => {
                            let status = page.settled.iter().find(|s| s.id == id);
                            fx.push(self.settle(r, status, now));
                        }
                        _ => gone.push(id),
                    }
                }
                fx.extend(self.withdraw(gone));
                self.expanded.retain(|id| ids.contains(id));
                self.busy.retain(|id| ids.contains(id));
                let requests = &self.requests;
                self.picks.retain(|id, (made_for, _)| {
                    requests
                        .iter()
                        .any(|r| &r.id == id && r.choices == *made_for)
                });
                self.phase = Phase::Ready;
                if !self.received_first_page {
                    self.received_first_page = true;
                    let queued = std::mem::take(&mut self.queued);
                    for (id, d, digest) in queued {
                        fx.extend(self.decide_from_banner(&id, d, digest.as_deref()));
                    }
                }
            }
            FeedEvent::NewlyNotified(list) => {
                if self.phase == Phase::SignedOut {
                    return fx;
                }
                for r in list {
                    self.posted.insert(r.id.clone());
                    fx.push(Effect::Post(r));
                }
            }
            FeedEvent::Unreachable => {
                if self.phase != Phase::SignedOut {
                    self.phase = Phase::Unreachable;
                }
            }
            FeedEvent::SignInRequired => {
                fx.push(Effect::StopFeed);
                self.needs_sign_in_again = true;
                self.phase = Phase::SignedOut;
                self.requests.clear();
                self.expanded.clear();
                self.busy.clear();
                self.picks.clear();
                fx.extend(self.drop_queued());
                // The stopped feed delivers no page: later banner actions find no row and are dropped.
                self.received_first_page = true;
                self.posted.clear();
                // `missed` stays: a session that lapsed while you were away is when it matters most.
                fx.push(Effect::WithdrawAll);
            }
        }
        fx
    }

    /// A button in the window. Only decisions the request offers are sent. An approval of a request with a
    /// review carries that review's digest; when the review asks a `confirm` question, `confirmed` says the user
    /// answered yes in the window (without it nothing is sent).
    pub fn decide_from_window(&mut self, id: &str, d: Decision) -> Vec<Effect> {
        let (reviewed, choices) = match self.requests.iter().find(|r| r.id == id) {
            Some(r) if r.actions.contains(&d) => {
                // A question to ask (the review's, or the broker's for the picks) is answered only through
                // `approve_confirmed`.
                if d != Decision::Deny && !self.questions(r, d).is_empty() {
                    return vec![];
                }
                let Some(choices) = self.choices_for(r, d) else {
                    return vec![];
                };
                (r.reviewed_for(d, false), choices)
            }
            _ => return vec![],
        };
        self.send_with(id, d, true, reviewed, choices)
    }

    /// The window's picks for a request: kept while its choices stay the same, else the page's most literal.
    pub fn picks(&self, id: &str) -> ChoicePicks {
        let r = self.requests.iter().find(|r| r.id == id);
        match (self.picks.get(id), r) {
            (Some((made_for, p)), Some(r)) if r.choices == *made_for => p.clone(),
            _ => ChoicePicks::new(r.and_then(|r| r.choices.as_ref())),
        }
    }

    /// The window changed a pick.
    pub fn set_picks(&mut self, id: &str, p: ChoicePicks) {
        if let Some(r) = self.requests.iter().find(|r| r.id == id) {
            self.picks.insert(id.to_string(), (r.choices.clone(), p));
        }
    }

    /// The page's choices `r` offers for Approve (level 5), if any.
    fn offered(r: &PendingRequest) -> Option<&PageChoices> {
        r.choices
            .as_ref()
            .filter(|c| !c.is_empty() && r.actions.contains(&Decision::Approve))
    }

    /// The questions asked before `d`: for Approve, the review's or the broker's in its place for the picks;
    /// for anything else that approves, the review's own.
    pub fn questions(&self, r: &PendingRequest, d: Decision) -> Vec<String> {
        if d == Decision::Approve {
            if let Some(c) = Self::offered(r) {
                return self.picks(&r.id).questions(Some(c), r.review.as_ref());
            }
        }
        r.review
            .as_ref()
            .and_then(|v| v.confirm.clone())
            .into_iter()
            .collect()
    }

    /// What `d` is sent with: `Some(None)` no choices, `Some(Some(..))` the picks that differ, `None` picks that
    /// cannot be approved (nothing is sent).
    fn choices_for(
        &self,
        r: &PendingRequest,
        d: Decision,
    ) -> Option<Option<serde_json::Map<String, serde_json::Value>>> {
        let c = match Self::offered(r) {
            Some(c) if d == Decision::Approve => c,
            _ => return Some(None),
        };
        let p = self.picks(&r.id);
        if !p.valid(c) {
            return None;
        }
        let w = p.wire(c);
        Some((!w.is_empty()).then_some(w))
    }

    /// The user answered yes to a review's confirmation question. `digest` is the review the dialog was opened
    /// on, pinned then and sent as is: if the review changed while the dialog was open, the broker answers 409
    /// and nothing is approved under text the user did not see.
    pub fn approve_confirmed(&mut self, id: &str, digest: &str) -> Vec<Effect> {
        self.decide_confirmed(id, Decision::Approve, digest)
    }

    /// What approving request `id` with the window's picks asks and sends, pinned when a dialog opens (None: not
    /// listed, or picks that cannot be approved).
    pub fn approve_pin(&self, id: &str) -> Option<ApprovePin> {
        let r = self.requests.iter().find(|r| r.id == id)?;
        Some(ApprovePin {
            questions: self.questions(r, Decision::Approve),
            choices: r.choices.clone(),
            wire: self.choices_for(r, Decision::Approve)?,
        })
    }

    /// `approve_confirmed` after the window's dialog asked `pin.questions`: sent only while approving would ask
    /// and send exactly what the dialog was opened on (the broker's choices and the picks did not change). A
    /// dialog left open on a stale pin sends nothing and says so.
    pub fn approve_asked(&mut self, id: &str, digest: &str, pin: &ApprovePin) -> Vec<Effect> {
        if self.approve_pin(id).as_ref() != Some(pin) {
            self.decide_error =
                Some("The request changed while you were deciding; look again.".into());
            return vec![];
        }
        self.approve_confirmed(id, digest)
    }

    /// `approve_confirmed` for any approving decision the request offers on a request with a review, after the
    /// window asked its question(s): sent with the digest the dialog was opened on, `confirmed` when that review
    /// asks a question (the dialog asked it too). A review without one (a pinned remote command's For… or
    /// Always…) is sent the same way, its digest pinned.
    pub fn decide_confirmed(&mut self, id: &str, d: Decision, digest: &str) -> Vec<Effect> {
        let (confirmed, choices) = match self.requests.iter().find(|r| r.id == id) {
            Some(r) if d != Decision::Deny && r.actions.contains(&d) => {
                let Some(choices) = self.choices_for(r, d) else {
                    return vec![];
                };
                match &r.review {
                    Some(v) => (v.confirm.is_some(), choices),
                    None => return vec![],
                }
            }
            _ => return vec![],
        };
        let reviewed = Some(Reviewed {
            digest: digest.to_string(),
            confirmed,
        });
        self.send_with(id, d, true, reviewed, choices)
    }

    /// A banner button: the broker's quick prompt (`text::banner_buttons`). `digest` is the review the banner's main
    /// button was posted with (it answers that review, its question shown in the banner). The decision is sent only
    /// while the request's quick prompt still offers it with that same review; a main button that changed opens
    /// the request instead. Before the first page the list is not known yet, so the action is queued (never sent
    /// unchecked).
    pub fn decide_from_banner(
        &mut self,
        id: &str,
        d: Decision,
        digest: Option<&str>,
    ) -> Vec<Effect> {
        if self.launched && !self.has_feed {
            return self.withdraw(vec![id.to_string()]); // signed out: no page will come
        }
        if !self.received_first_page {
            self.queued
                .push((id.to_string(), d, digest.map(str::to_string)));
            return vec![];
        }
        let Some(r) = self.requests.iter().find(|r| r.id == id) else {
            // Not shown any more (decided elsewhere, expired): drop the stale banner.
            return self.withdraw(vec![id.to_string()]);
        };
        if d == Decision::Deny {
            return if text::quick_deny(r) {
                self.send(id, d, false, None)
            } else {
                self.withdraw(vec![id.to_string()])
            };
        }
        if text::quick_main(r) != Some(text::QuickMain::Decide(d)) {
            return self.focus(id); // its offer changed since the banner was posted: show the request
        }
        match (text::quick_reviewed(r), digest) {
            (Some(rv), Some(posted)) if rv.digest == posted => self.send(id, d, false, Some(rv)),
            (None, None) if r.review.is_none() => self.send(id, d, false, None),
            _ => self.focus(id), // the review changed since (or the banner had none): read it in the window
        }
    }

    fn send(
        &mut self,
        id: &str,
        d: Decision,
        from_window: bool,
        reviewed: Option<Reviewed>,
    ) -> Vec<Effect> {
        self.send_with(id, d, from_window, reviewed, None)
    }

    fn send_with(
        &mut self,
        id: &str,
        d: Decision,
        from_window: bool,
        reviewed: Option<Reviewed>,
        choices: Option<serde_json::Map<String, serde_json::Value>>,
    ) -> Vec<Effect> {
        if !self.has_feed || self.busy.contains(id) {
            return vec![];
        }
        self.busy.insert(id.to_string());
        self.decide_error = None;
        vec![Effect::Send {
            id: id.to_string(),
            decision: d,
            from_window,
            reviewed,
            choices,
        }]
    }

    /// The answer to an `Effect::Send`.
    pub fn decision_done(
        &mut self,
        id: &str,
        from_window: bool,
        result: Result<DecideResult, Error>,
    ) -> Vec<Effect> {
        self.busy.remove(id);
        match result {
            Ok(DecideResult::Ok | DecideResult::AlreadyDecided | DecideResult::NotFound) => {
                // Settled either way; the feed already dropped the row. No error for 410.
                let mut fx = self.withdraw(vec![id.to_string()]);
                // That was the last one: close the window. The feed's page without this row may not have
                // reached `requests` yet, so it is ignored here. Another decision in flight keeps it open.
                if from_window
                    && self.busy.is_empty()
                    && self.decide_error.is_none()
                    && self.requests.iter().all(|r| r.id == id)
                {
                    fx.push(Effect::CloseWindow);
                }
                fx
            }
            Ok(DecideResult::Changed) => {
                self.decide_error = Some(
                    "This request changed after it was shown, or can no longer be approved here. Read it again."
                        .into(),
                );
                self.refused_from_banner(id, from_window)
            }
            Ok(DecideResult::Refused) => {
                self.decide_error =
                    Some("The broker refused that decision (it no longer offers it).".into());
                self.refused_from_banner(id, from_window)
            }
            Err(Error::SignInRequired) => self.handle(FeedEvent::SignInRequired),
            Err(e) => {
                self.decide_error = Some(format!(
                    "The decision may not have reached the broker: {}",
                    text::describe(&e)
                ));
                vec![]
            }
        }
    }

    /// A banner's decision the broker refused (409 or 400): the request is still pending and the banner is gone,
    /// so the window opens on it, with the error, instead of the press being lost.
    fn refused_from_banner(&mut self, id: &str, from_window: bool) -> Vec<Effect> {
        if from_window {
            vec![]
        } else {
            self.focus(id)
        }
    }

    pub fn toggle_expanded(&mut self, id: &str) {
        if !self.expanded.remove(id) {
            self.expanded.insert(id.to_string());
        }
    }

    /// A banner was clicked: open the window on that request.
    pub fn focus(&mut self, id: &str) -> Vec<Effect> {
        let mut fx = Vec::new();
        if self.requests.iter().any(|r| r.id == id) {
            self.expanded.insert(id.to_string());
            self.focused = Some(id.to_string());
        } else {
            fx.extend(self.withdraw(vec![id.to_string()]));
        }
        fx.push(Effect::PresentWindow);
        fx
    }

    /// Forget the missed list (the window's Clear button).
    pub fn clear_missed(&mut self) {
        self.missed.clear();
    }

    fn settle(&mut self, r: &PendingRequest, status: Option<&SettledRequest>, now: f64) -> Effect {
        let outcome = Outcome::from_status(status.map(|s| s.status.as_str()), r.expires, now);
        let s = Settled::of(r, outcome, now);
        self.posted.remove(&r.id);
        if outcome.missed() {
            self.missed.retain(|m| m.id != r.id);
            self.missed.push_front(s.clone());
            self.missed.truncate(MAX_MISSED);
        }
        Effect::Settle(s)
    }

    fn drop_queued(&mut self) -> Vec<Effect> {
        let ids: Vec<String> = std::mem::take(&mut self.queued)
            .into_iter()
            .map(|(id, _, _)| id)
            .collect();
        self.withdraw(ids)
    }

    fn withdraw(&mut self, ids: Vec<String>) -> Vec<Effect> {
        if ids.is_empty() {
            return vec![];
        }
        for id in &ids {
            self.posted.remove(id);
        }
        vec![Effect::Withdraw(ids)]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{PendingPage, SettledRequest};

    #[test]
    fn yolo_follows_the_page_and_ends_with_the_session() {
        let mut s = Session::new();
        s.signed_in();
        s.installed();
        s.handle(FeedEvent::Page(PendingPage {
            version: 2,
            requests: vec![],
            settled: vec![],
            grants: vec![],
            retry_after: None,
            yolo: Some(crate::models::Yolo {
                until: 1_900_000_000,
                remaining_s: 600,
            }),
        }));
        assert_eq!(s.yolo_until, Some(1_900_000_000));
        s.handle(page(&[]));
        assert_eq!(s.yolo_until, None);
        s.handle(FeedEvent::Page(PendingPage {
            version: 3,
            requests: vec![],
            settled: vec![],
            grants: vec![],
            retry_after: None,
            yolo: Some(crate::models::Yolo {
                until: 5,
                remaining_s: 0,
            }),
        }));
        s.sign_out();
        assert_eq!(s.yolo_until, None);
    }

    #[test]
    fn grants_follow_the_page_and_end_with_the_session() {
        let mut s = Session::new();
        s.signed_in();
        s.installed();
        let g: crate::models::ActiveGrant = serde_json::from_value(serde_json::json!({
            "id": "ab12cd34", "kind": "host", "covers": "every remote command on ryan@nas",
            "until": 1_900_000_000
        }))
        .unwrap();
        s.handle(FeedEvent::Page(PendingPage {
            version: 2,
            requests: vec![],
            settled: vec![],
            grants: vec![g.clone()],
            retry_after: None,
            yolo: None,
        }));
        assert_eq!(s.grants, vec![g]);
        s.handle(page(&[]));
        assert!(s.grants.is_empty());
        s.handle(FeedEvent::Page(PendingPage {
            version: 3,
            requests: vec![],
            settled: vec![],
            grants: vec![s_grant()],
            retry_after: None,
            yolo: None,
        }));
        assert_eq!(s.grants.len(), 1);
        s.sign_out();
        assert!(s.grants.is_empty());
    }

    fn s_grant() -> crate::models::ActiveGrant {
        serde_json::from_value(serde_json::json!({"id": "1", "covers": "x", "until": 5})).unwrap()
    }

    fn page(ids: &[&str]) -> FeedEvent {
        FeedEvent::Page(PendingPage {
            version: 1,
            requests: ids.iter().map(|i| PendingRequest::sample(i)).collect(),
            settled: vec![],
            grants: vec![],
            retry_after: None,
            yolo: None,
        })
    }

    fn ready() -> Session {
        let mut s = Session::new();
        s.installed();
        s.signed_in();
        s
    }

    fn send(id: &str, d: Decision, w: bool) -> Effect {
        Effect::Send {
            id: id.into(),
            decision: d,
            from_window: w,
            reviewed: None,
            choices: None,
        }
    }

    #[test]
    fn banner_actions_before_the_first_page_are_queued_then_checked() {
        let mut s = ready();
        assert_eq!(s.decide_from_banner("a", Decision::Approve, None), vec![]);
        assert_eq!(s.decide_from_banner("gone", Decision::Deny, None), vec![]);
        let fx = s.handle(page(&["a"]));
        assert_eq!(
            fx,
            vec![
                send("a", Decision::Approve, false),
                Effect::Withdraw(vec!["gone".into()])
            ]
        );
    }

    #[test]
    fn a_banner_action_the_request_does_not_offer_is_dropped() {
        let mut s = ready();
        s.handle(page(&["a"]));
        s.requests[0].banner_actions = vec![Decision::Deny];
        // not sent: the banner's offer changed, so the request is shown instead
        assert_eq!(
            s.decide_from_banner("a", Decision::Approve, None),
            vec![Effect::PresentWindow]
        );
        assert_eq!(
            s.decide_from_banner("a", Decision::Deny, None),
            vec![send("a", Decision::Deny, false)]
        );
        // busy: a second press sends nothing
        assert_eq!(s.decide_from_banner("a", Decision::Deny, None), vec![]);
    }

    #[test]
    fn without_a_session_banner_actions_only_remove_the_banner() {
        let mut s = Session::new();
        s.decide_from_banner("q", Decision::Approve, None);
        assert_eq!(s.no_session(), vec![Effect::Withdraw(vec!["q".into()])]);
        assert_eq!(
            s.decide_from_banner("a", Decision::Approve, None),
            vec![Effect::Withdraw(vec!["a".into()])]
        );
    }

    #[test]
    fn window_decisions_need_an_offered_action() {
        let mut s = ready();
        s.handle(page(&["a"]));
        assert_eq!(
            s.decide_from_window("a", Decision::Always(crate::models::GrantKind::Risk)),
            vec![]
        );
        assert_eq!(s.decide_from_window("zzz", Decision::Approve), vec![]);
        assert_eq!(
            s.decide_from_window("a", Decision::Approve),
            vec![send("a", Decision::Approve, true)]
        );
        assert!(s.busy.contains("a"));
    }

    #[test]
    fn settling_the_last_request_from_the_window_closes_it() {
        let mut s = ready();
        s.handle(page(&["a", "b"]));
        s.decide_from_window("a", Decision::Approve);
        // b is still listed: stays open
        assert_eq!(
            s.decision_done("a", true, Ok(DecideResult::Ok)),
            vec![Effect::Withdraw(vec!["a".into()])]
        );
        s.handle(page(&["b"]));
        s.decide_from_window("b", Decision::Deny);
        assert_eq!(
            s.decision_done("b", true, Ok(DecideResult::AlreadyDecided)),
            vec![Effect::Withdraw(vec!["b".into()]), Effect::CloseWindow]
        );
    }

    #[test]
    fn refused_and_failed_decisions_show_an_error() {
        let mut s = ready();
        s.handle(page(&["a"]));
        s.decide_from_window("a", Decision::Approve);
        assert_eq!(
            s.decision_done("a", true, Ok(DecideResult::Refused)),
            vec![]
        );
        assert!(s.decide_error.as_deref().unwrap().contains("refused"));
        s.decide_from_window("a", Decision::Approve);
        assert_eq!(s.decide_error, None);
        s.decision_done("a", true, Err(Error::Network));
        assert_eq!(
            s.decide_error.as_deref(),
            Some("The decision may not have reached the broker: Can't reach the server.")
        );
        assert!(s.busy.is_empty());
    }

    #[test]
    fn sign_in_required_clears_everything() {
        let mut s = ready();
        s.handle(page(&["a"]));
        s.handle(FeedEvent::NewlyNotified(vec![PendingRequest::sample("a")]));
        let p = s.picks("a");
        s.set_picks("a", p);
        let fx = s.handle(FeedEvent::SignInRequired);
        assert_eq!(fx, vec![Effect::StopFeed, Effect::WithdrawAll]);
        assert_eq!(s.phase, Phase::SignedOut);
        assert!(s.needs_sign_in_again && s.requests.is_empty() && s.picks.is_empty());
        // pages from a feed still winding down are ignored
        assert_eq!(s.handle(page(&["a"])), vec![]);
        assert!(s.requests.is_empty());
        // a decision failing with sign-in required does the same
        let mut s = ready();
        s.handle(page(&["a"]));
        s.decide_from_window("a", Decision::Deny);
        assert!(s
            .decision_done("a", true, Err(Error::SignInRequired))
            .contains(&Effect::StopFeed));
    }

    #[test]
    fn banners_of_rows_that_left_say_how_they_ended() {
        let mut s = ready();
        s.clock = || 1000.0;
        s.handle(page(&["a", "b"]));
        let fx = s.handle(FeedEvent::NewlyNotified(vec![
            PendingRequest::sample("a"),
            PendingRequest::sample("b"),
        ]));
        assert_eq!(fx.len(), 2);
        let fx = s.handle(page(&["b"]));
        let [Effect::Settle(st)] = fx.as_slice() else {
            panic!("{fx:?}")
        };
        assert_eq!(st.id, "a");
        assert_eq!(st.outcome, Outcome::Expired); // no `settled` from the broker: its expiry has passed
        assert!(st.title.starts_with("Expired: "), "{}", st.title);
        assert_eq!(st.at, 1000.0);
        assert_eq!(s.missed.len(), 1);
        assert_eq!(s.handle(page(&["b"])), vec![]); // once
    }

    fn page_settled(ids: &[&str], settled: &[(&str, &str)]) -> FeedEvent {
        FeedEvent::Page(PendingPage {
            version: 1,
            requests: ids.iter().map(|i| PendingRequest::sample(i)).collect(),
            settled: settled
                .iter()
                .map(|(id, st)| SettledRequest {
                    id: id.to_string(),
                    status: st.to_string(),
                })
                .collect(),
            grants: vec![],
            retry_after: None,
            yolo: None,
        })
    }

    #[test]
    fn decided_elsewhere_is_said_and_not_missed() {
        let mut s = ready();
        s.handle(page(&["a", "b"]));
        s.handle(FeedEvent::NewlyNotified(vec![
            PendingRequest::sample("a"),
            PendingRequest::sample("b"),
        ]));
        let fx = s.handle(page_settled(&[], &[("a", "approved"), ("b", "denied")]));
        let got: Vec<(String, Outcome)> = fx
            .iter()
            .map(|e| match e {
                Effect::Settle(st) => (st.id.clone(), st.outcome),
                other => panic!("{other:?}"),
            })
            .collect();
        assert_eq!(
            got,
            vec![
                ("a".into(), Outcome::ApprovedElsewhere),
                ("b".into(), Outcome::DeniedElsewhere)
            ]
        );
        assert!(s.missed.is_empty());
    }

    #[test]
    fn a_banner_this_app_is_deciding_is_withdrawn_not_settled() {
        let mut s = ready();
        s.handle(page(&["a"]));
        s.handle(FeedEvent::NewlyNotified(vec![PendingRequest::sample("a")]));
        assert_eq!(s.decide_from_banner("a", Decision::Deny, None).len(), 1);
        assert_eq!(
            s.handle(page_settled(&[], &[("a", "denied")])),
            vec![Effect::Withdraw(vec!["a".into()])]
        );
        assert!(s.missed.is_empty());
    }

    #[test]
    fn the_missed_list_is_newest_first_bounded_and_cleared() {
        let mut s = ready();
        for i in 0..(MAX_MISSED + 3) {
            let id = format!("r{i}");
            s.handle(page(&[&id]));
            s.handle(FeedEvent::NewlyNotified(vec![PendingRequest::sample(&id)]));
            s.handle(page_settled(&[], &[(&id, "expired")]));
        }
        assert_eq!(s.missed.len(), MAX_MISSED);
        assert_eq!(s.missed[0].id, format!("r{}", MAX_MISSED + 2));
        s.clear_missed();
        assert!(s.missed.is_empty());
        s.handle(page(&["x"]));
        s.handle(FeedEvent::NewlyNotified(vec![PendingRequest::sample("x")]));
        s.handle(page(&[]));
        assert_eq!(s.missed.len(), 1);
        // a lapsed session keeps it; only a sign-out (or Clear) forgets it
        s.handle(FeedEvent::SignInRequired);
        assert_eq!(s.missed.len(), 1);
        s.end_session(); // signing in again
        assert_eq!(s.missed.len(), 1);
        s.sign_out();
        assert!(s.missed.is_empty());
    }

    #[test]
    fn outcome_from_status() {
        use Outcome::*;
        assert_eq!(Outcome::from_status(Some("expired"), 9e9, 0.0), Expired);
        assert_eq!(
            Outcome::from_status(Some("approved"), 0.0, 9.0),
            ApprovedElsewhere
        );
        assert_eq!(
            Outcome::from_status(Some("denied"), 0.0, 9.0),
            DeniedElsewhere
        );
        assert_eq!(Outcome::from_status(Some("failed"), 0.0, 9.0), Closed);
        assert_eq!(Outcome::from_status(None, 10.0, 9.0), Expired); // within 2 s of its expiry
        assert_eq!(Outcome::from_status(None, 100.0, 9.0), Closed);
        assert_eq!(Closed.label(), "No longer pending");
        assert!(Expired.missed() && !ApprovedElsewhere.missed() && !Closed.missed());
    }

    #[test]
    fn unreachable_and_back() {
        let mut s = ready();
        s.handle(FeedEvent::Unreachable);
        assert_eq!(s.phase, Phase::Unreachable);
        s.handle(page(&[]));
        assert_eq!(s.phase, Phase::Ready);
        let mut out = Session::new();
        out.handle(FeedEvent::Unreachable);
        assert_eq!(out.phase, Phase::SignedOut);
    }

    #[test]
    fn focus_expands_or_withdraws() {
        let mut s = ready();
        s.handle(page(&["a"]));
        assert_eq!(s.focus("a"), vec![Effect::PresentWindow]);
        assert!(s.expanded.contains("a") && s.focused.as_deref() == Some("a"));
        assert_eq!(
            s.focus("x"),
            vec![Effect::Withdraw(vec!["x".into()]), Effect::PresentWindow]
        );
        s.toggle_expanded("a");
        assert!(!s.expanded.contains("a"));
    }

    #[test]
    fn sign_out_stops_and_clears() {
        let mut s = ready();
        s.handle(page(&["a"]));
        assert_eq!(s.sign_out(), vec![Effect::StopFeed, Effect::WithdrawAll]);
        assert_eq!(s.phase, Phase::SignedOut);
        assert!(!s.needs_sign_in_again);
        assert_eq!(
            s.decide_from_banner("a", Decision::Approve, None),
            vec![Effect::Withdraw(vec!["a".into()])]
        );
    }

    fn reviewed_page() -> FeedEvent {
        let mut r = PendingRequest::sample("s");
        r.mode = "sudo".into();
        r.banner_actions = vec![Decision::Deny];
        r.review = Some(crate::models::Review {
            text: "Run as root on h:\n\nls /root".into(),
            approve_label: "Run as root".into(),
            confirm: Some("Run this command as root on h?".into()),
            digest: "d1".into(),
        });
        FeedEvent::Page(PendingPage {
            version: 1,
            requests: vec![r],
            settled: vec![],
            grants: vec![],
            retry_after: None,
            yolo: None,
        })
    }

    #[test]
    fn a_reviewed_approval_carries_the_digest_and_needs_the_confirmation() {
        let mut s = ready();
        s.handle(reviewed_page());
        assert_eq!(s.decide_from_window("s", Decision::Approve), vec![]);
        assert_eq!(
            s.approve_confirmed("s", "d1"),
            vec![Effect::Send {
                id: "s".into(),
                decision: Decision::Approve,
                from_window: true,
                reviewed: Some(Reviewed {
                    digest: "d1".into(),
                    confirmed: true
                }),
                choices: None,
            }]
        );
    }

    #[test]
    fn a_deny_needs_no_review_and_a_banner_never_approves_a_reviewed_request() {
        let mut s = ready();
        s.handle(reviewed_page());
        assert_eq!(
            s.decide_from_banner("s", Decision::Approve, None),
            vec![Effect::PresentWindow]
        );
        assert_eq!(s.focused.as_deref(), Some("s"));
        assert_eq!(
            s.decide_from_window("s", Decision::Deny),
            vec![send("s", Decision::Deny, true)]
        );
    }

    /// The broker's quick prompt approves a reviewed kind from the banner (its question shown there): the tap
    /// sends the digest the banner was posted with, confirmed; another digest, or none, opens the request.
    #[test]
    fn a_quick_approve_answers_the_review_the_banner_was_posted_with() {
        let mut s = ready();
        let FeedEvent::Page(mut page) = reviewed_page() else {
            unreachable!()
        };
        page.requests[0].quick = Some(crate::models::Quick {
            primary: Some(crate::models::QuickPrimary {
                action: "approve".into(),
                label: "Approve".into(),
                reviewed: Some("d1".into()),
                confirm: Some("Run this command as root on h?".into()),
            }),
            deny: Some("Deny".into()),
            more: "More options".into(),
        });
        s.handle(FeedEvent::Page(page));
        assert_eq!(
            s.decide_from_banner("s", Decision::Approve, Some("d0")),
            vec![Effect::PresentWindow]
        );
        assert_eq!(
            s.decide_from_banner("s", Decision::Approve, None),
            vec![Effect::PresentWindow]
        );
        assert_eq!(
            s.decide_from_banner("s", Decision::Approve, Some("d1")),
            vec![Effect::Send {
                id: "s".into(),
                decision: Decision::Approve,
                from_window: false,
                reviewed: Some(Reviewed {
                    digest: "d1".into(),
                    confirmed: true
                }),
                choices: None,
            }]
        );
    }

    /// A banner approval the broker refused (the review changed, or the offer did) opens the window on the request,
    /// which is still pending; from the window it only shows the error.
    #[test]
    fn a_refused_banner_decision_opens_the_window() {
        let mut s = ready();
        s.handle(page(&["a"]));
        for r in [DecideResult::Changed, DecideResult::Refused] {
            s.decision_done("a", true, Ok(r));
            assert!(s.decide_error.is_some());
            assert_eq!(
                s.decision_done("a", false, Ok(r)),
                vec![Effect::PresentWindow]
            );
            assert_eq!(s.focused.as_deref(), Some("a"));
        }
    }

    /// Level 5: the window's picks go with Approve (only what differs), never with Deny or a grant; picks that
    /// cannot be approved send nothing, and a pick that asks the broker's question needs `approve_confirmed`.
    #[test]
    fn the_windows_picks_go_with_approve() {
        let mut s = ready();
        s.handle(page(&["a"]));
        let c: PageChoices = serde_json::from_value(serde_json::json!({
            "session_limits": {"ttl_s": {"min": 60, "max": 900}, "max_calls": {"min": 1, "max": 50}},
            "entries": [{"index": 0, "label": "a"}, {"index": 1, "label": "b"}],
            "apply_confirm": "Apply only the entries you picked?"
        }))
        .unwrap();
        s.requests[0].choices = Some(c.clone());
        s.requests[0].review = Some(crate::models::Review {
            text: "t".into(),
            approve_label: "Apply all 2".into(),
            confirm: None,
            digest: "d1".into(),
        });
        let mut p = s.picks("a");
        p.ttl_s = Some(300);
        s.set_picks("a", p.clone());
        let Effect::Send {
            choices, reviewed, ..
        } = &s.decide_from_window("a", Decision::Approve)[0]
        else {
            panic!("not sent")
        };
        assert_eq!(
            choices.clone().map(serde_json::Value::Object),
            Some(serde_json::json!({"session_limits": {"ttl_s": 300}}))
        );
        assert_eq!(reviewed.as_ref().map(|r| r.confirmed), Some(false));
        s.busy.clear();
        // only some entries: the broker's question first, so only through approve_confirmed
        p.apply = [1].into();
        s.set_picks("a", p.clone());
        assert_eq!(
            s.questions(&s.requests[0].clone(), Decision::Approve),
            vec!["Apply only the entries you picked?"]
        );
        assert_eq!(s.decide_from_window("a", Decision::Approve), vec![]);
        let Effect::Send { choices, .. } = &s.approve_confirmed("a", "d1")[0] else {
            panic!("not sent")
        };
        assert_eq!(choices.as_ref().unwrap()["apply"], serde_json::json!([1]));
        s.busy.clear();
        // the picks changed while the dialog was open (same question): not sent
        let pin = s.approve_pin("a").unwrap();
        assert_eq!(pin.questions, vec!["Apply only the entries you picked?"]);
        let mut p2 = p.clone();
        p2.ttl_s = Some(900);
        s.set_picks("a", p2);
        assert_eq!(s.approve_asked("a", "d1", &pin), vec![]);
        assert!(s.decide_error.is_some());
        s.set_picks("a", p.clone());
        assert_eq!(s.approve_pin("zzz"), None);
        // none picked: nothing to approve
        p.apply = [].into();
        s.set_picks("a", p);
        assert_eq!(s.approve_confirmed("a", "d1"), vec![]);
        // Deny carries none
        let Effect::Send { choices, .. } = &s.decide_from_window("a", Decision::Deny)[0] else {
            panic!("not sent")
        };
        assert_eq!(choices, &None);
        // new choices from the broker start over
        s.busy.clear();
        let mut other = c;
        other.apply_confirm = Some("Another question?".into());
        s.requests[0].choices = Some(other);
        assert_eq!(s.picks("a").apply, [0, 1].into());
        // picks never outlive the session
        let mut p = s.picks("a");
        p.ttl_s = Some(120);
        s.set_picks("a", p);
        s.end_session();
        assert!(s.picks.is_empty());
    }

    #[test]
    fn a_banner_deny_of_a_reviewed_request_is_sent() {
        // Security review fix 1: the broker keeps Deny in banner_actions for the kinds approved after a review,
        // and the banner's Deny is sent (never dropped).
        let mut s = ready();
        s.handle(reviewed_page());
        assert_eq!(
            s.decide_from_banner("s", Decision::Deny, None),
            vec![send("s", Decision::Deny, false)]
        );
    }

    #[test]
    fn a_confirmed_approval_sends_the_digest_the_dialog_was_opened_on() {
        // Security review fix 3: the review changes while the confirmation dialog is open. The approval carries
        // the digest the dialog showed (the broker then answers 409), never the new one.
        let mut s = ready();
        s.handle(reviewed_page());
        let FeedEvent::Page(mut page) = reviewed_page() else {
            unreachable!()
        };
        page.version = 2;
        page.requests[0].review.as_mut().unwrap().digest = "d2".into();
        s.handle(FeedEvent::Page(page));
        assert_eq!(
            s.approve_confirmed("s", "d1"),
            vec![Effect::Send {
                id: "s".into(),
                decision: Decision::Approve,
                from_window: true,
                reviewed: Some(Reviewed {
                    digest: "d1".into(),
                    confirmed: true
                }),
                choices: None,
            }]
        );
    }

    #[test]
    fn a_root_grant_is_sent_only_confirmed_with_the_review_digest() {
        let mut s = ready();
        let FeedEvent::Page(mut page) = reviewed_page() else {
            unreachable!()
        };
        let root = Decision::Grant(crate::models::GrantKind::Risk, 30); // a root command's own risk grant
        page.requests[0].actions.push(root);
        s.handle(FeedEvent::Page(page));
        assert_eq!(s.decide_from_window("s", root), vec![]); // never without both questions answered
        assert_eq!(
            s.decide_confirmed("s", root, "d1"),
            vec![Effect::Send {
                id: "s".into(),
                decision: root,
                from_window: true,
                reviewed: Some(Reviewed {
                    digest: "d1".into(),
                    confirmed: true
                }),
                choices: None,
            }]
        );
        let other = Decision::Grant(crate::models::GrantKind::Any, 30);
        assert_eq!(s.decide_confirmed("s", other, "d1"), vec![]); // not offered
        assert_eq!(s.decide_confirmed("s", Decision::Deny, "d1"), vec![]);
    }

    #[test]
    fn approve_confirmed_needs_a_review() {
        let mut s = ready();
        s.handle(page(&["a"]));
        assert_eq!(s.approve_confirmed("a", "d1"), vec![]);
        assert_eq!(s.approve_confirmed("zzz", "d1"), vec![]);
        // A review without a question (a pinned remote command): the dialog's digest, not confirmed.
        s.requests[0].review = Some(crate::models::Review {
            text: "Run on h as ryan:\n\nuptime".into(),
            approve_label: "Run".into(),
            confirm: None,
            digest: "d1".into(),
        });
        assert_eq!(
            s.approve_confirmed("a", "d1"),
            vec![Effect::Send {
                id: "a".into(),
                decision: Decision::Approve,
                from_window: true,
                reviewed: Some(Reviewed {
                    digest: "d1".into(),
                    confirmed: false
                }),
                choices: None,
            }]
        );
    }

    #[test]
    fn a_changed_review_is_reported() {
        let mut s = ready();
        s.handle(reviewed_page());
        s.approve_confirmed("s", "d1");
        assert_eq!(
            s.decision_done("s", true, Ok(DecideResult::Changed)),
            vec![]
        );
        assert!(s.decide_error.as_deref().unwrap().contains("changed"));
        assert!(s.busy.is_empty());
    }

    /// A banner's "Allow N min" sends exactly the request's default grant, and only where its banner may approve;
    /// an offer that changed since the banner was posted opens the request instead.
    #[test]
    fn a_banner_grant_is_exactly_the_default_grant() {
        use crate::models::GrantKind;
        let g = Decision::Grant(GrantKind::Risk, 30);
        let other = Decision::Grant(GrantKind::Risk, 60);
        let mut s = ready();
        s.handle(page(&["a"]));
        s.requests[0].actions.extend([g, other]);
        s.requests[0].default_grant = Some(g);
        assert!(s
            .decide_from_banner("a", other, None)
            .contains(&Effect::PresentWindow));
        assert_eq!(
            s.decide_from_banner("a", g, None),
            vec![send("a", g, false)]
        );
        let mut s = ready();
        s.handle(page(&["b"]));
        s.requests[0].actions.push(g);
        s.requests[0].default_grant = Some(g);
        s.requests[0].banner_actions = vec![Decision::Deny];
        assert!(s
            .decide_from_banner("b", g, None)
            .contains(&Effect::PresentWindow));
    }
}
