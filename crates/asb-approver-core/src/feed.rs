//! The long-poll loop over `GET /v1/approver/pending`, on its own thread.

use crate::api::ApiClient;
use crate::error::Error;
use crate::models::{DecideResult, Decision, PendingPage, PendingRequest, Reviewed};
use std::collections::{HashSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

#[derive(Debug, Clone, PartialEq)]
pub enum FeedEvent {
    /// The pending list changed (new version or different rows). Also means "reachable again".
    Page(PendingPage),
    /// Requests whose `notified` turned true since the last page (or that arrived already notified): post one
    /// banner each. Each id is reported once.
    NewlyNotified(Vec<PendingRequest>),
    /// The broker could not be reached (reported once per outage); the feed keeps retrying.
    Unreachable,
    /// The session cannot be refreshed: show "Sign in again". The feed has stopped; `start()` after signing in.
    SignInRequired,
}

pub type Emit = Arc<dyn Fn(FeedEvent) + Send + Sync>;
/// Sleeps for the given seconds, or less when `stop()` interrupts it. Injectable for tests.
pub type Sleeper = Arc<dyn Fn(f64) + Send + Sync>;

struct State {
    generation: u64,
    running: bool,
    last_page: Option<PendingPage>,
    notified_ids: HashSet<String>,
    locally_removed: HashSet<String>,
    reachable: bool,
    outbox: VecDeque<FeedEvent>,
    emitting: bool,
}

struct EmitGuard<'a>(&'a Shared);

impl Drop for EmitGuard<'_> {
    fn drop(&mut self) {
        let mut s = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        s.emitting = false;
    }
}

/// Drains `s.outbox` in strict FIFO state-transition order without holding `shared.state` across `emit`.
/// Callers must have already observed `!s.emitting` and set `s.emitting = true` under `shared.state`.
fn drain_outbox(shared: &Shared) {
    let guard = EmitGuard(shared);
    loop {
        let next = {
            let mut s = shared.state.lock().unwrap();
            match s.outbox.pop_front() {
                Some(ev) => Some(ev),
                None => {
                    s.emitting = false;
                    None
                }
            }
        };
        let Some(ev) = next else {
            std::mem::forget(guard);
            return;
        };
        (shared.emit)(ev);
    }
}

struct Shared {
    api: Arc<ApiClient>,
    emit: Emit,
    wait: u64,
    state: Mutex<State>,
    wake: Condvar,
    sleeper: Option<Sleeper>,
}

#[derive(Clone)]
pub struct PendingFeed {
    shared: Arc<Shared>,
}

/// Delay before retry number `attempt` (0-based): 1, 2, 4, 8, 16, then 30 s.
pub fn backoff(attempt: u32) -> f64 {
    let exp = attempt.min(5);
    (1u64 << exp).min(30) as f64
}

impl PendingFeed {
    /// `wait` is the long-poll seconds (the broker caps it at 25). Events go to `emit`, from the feed's thread
    /// and from `decide`/`remove`.
    pub fn new(api: Arc<ApiClient>, wait: u64, emit: Emit) -> PendingFeed {
        PendingFeed::with_sleeper(api, wait, emit, None)
    }

    pub fn with_sleeper(
        api: Arc<ApiClient>,
        wait: u64,
        emit: Emit,
        sleeper: Option<Sleeper>,
    ) -> PendingFeed {
        PendingFeed {
            shared: Arc::new(Shared {
                api,
                emit,
                wait,
                state: Mutex::new(State {
                    generation: 0,
                    running: false,
                    last_page: None,
                    notified_ids: HashSet::new(),
                    locally_removed: HashSet::new(),
                    reachable: true,
                    outbox: VecDeque::new(),
                    emitting: false,
                }),
                wake: Condvar::new(),
                sleeper,
            }),
        }
    }

    pub fn api(&self) -> &Arc<ApiClient> {
        &self.shared.api
    }

    /// Starts polling (no-op while running).
    pub fn start(&self) {
        let gen = {
            let mut s = self.shared.state.lock().unwrap();
            if s.running {
                return;
            }
            s.running = true;
            s.generation += 1;
            s.generation
        };
        let shared = self.shared.clone();
        std::thread::Builder::new()
            .name("asb-feed".into())
            .spawn(move || run(&shared, gen))
            .expect("spawn the feed thread");
    }

    /// Stops polling. A long poll in flight finishes in the background and its answer is dropped.
    pub fn stop(&self) {
        let mut s = self.shared.state.lock().unwrap();
        s.generation += 1;
        s.running = false;
        s.outbox.clear();
        self.shared.wake.notify_all();
    }

    pub fn is_running(&self) -> bool {
        self.shared.state.lock().unwrap().running
    }

    /// The last page (with local removals applied).
    pub fn current_page(&self) -> Option<PendingPage> {
        self.shared.state.lock().unwrap().last_page.clone()
    }

    /// Decides through the API (blocking). When the request is settled either way (200, 410 decided elsewhere,
    /// 404 gone) the row is dropped at once and a `Page` without it is emitted. On 409 the list is fetched
    /// again at once (`refresh_now`).
    pub fn decide(
        &self,
        id: &str,
        decision: Decision,
        device: &str,
        reviewed: Option<&Reviewed>,
        choices: Option<&serde_json::Map<String, serde_json::Value>>,
    ) -> Result<DecideResult, Error> {
        let result = self
            .shared
            .api
            .decide(id, decision, device, reviewed, choices)?;
        match result {
            // The review changed while it was shown, or the broker no longer offers that decision: fetch the list
            // now, so the request as it is now (its new review, hold or buttons) shows without waiting for the
            // long poll.
            DecideResult::Changed | DecideResult::Refused => self.refresh_now(),
            _ => self.remove(id),
        }
        Ok(result)
    }

    /// Turns YOLO mode off through the API (blocking), then fetches the list at once so the indicator goes.
    pub fn yolo_off(&self) -> Result<bool, Error> {
        let was_on = self.shared.api.yolo_off()?;
        self.refresh_now();
        Ok(was_on)
    }

    /// Revokes an active timed approval through the API (blocking), then fetches the list at once so it goes.
    pub fn revoke_grant(&self, id: &str) -> Result<bool, Error> {
        let ended = self.shared.api.revoke_grant(id)?;
        self.refresh_now();
        Ok(ended)
    }

    /// Fetches the pending list at once (no wait) and emits it if it changed. Errors are left to the loop; a
    /// page older than the one shown (the long poll answered first) is dropped.
    pub fn refresh_now(&self) {
        let Ok(page) = self.shared.api.pending(None, 0) else {
            return;
        };
        let should_drain = {
            let mut s = self.shared.state.lock().unwrap();
            if s.last_page
                .as_ref()
                .is_some_and(|l| page.version < l.version)
            {
                return;
            }
            let events = accept(&mut s, page, false);
            if events.is_empty() {
                return;
            }
            s.outbox.extend(events);
            if s.emitting {
                false
            } else {
                s.emitting = true;
                true
            }
        };
        if should_drain {
            drain_outbox(&self.shared);
        }
    }

    /// Drops a row locally and emits the page without it (no-op if it is not shown).
    pub fn remove(&self, id: &str) {
        let should_drain = {
            let mut s = self.shared.state.lock().unwrap();
            let Some(page) = s.last_page.as_mut() else {
                return;
            };
            if !page.requests.iter().any(|r| r.id == id) {
                return;
            }
            page.requests.retain(|r| r.id != id);
            let page = page.clone();
            // Remember locally decided ids so an in-flight older poll cannot resurrect them or
            // re-trigger a NewlyNotified banner; pruned as soon as the broker drops the id.
            s.locally_removed.insert(id.to_string());
            s.outbox.push_back(FeedEvent::Page(page));
            if s.emitting {
                false
            } else {
                s.emitting = true;
                true
            }
        };
        if should_drain {
            drain_outbox(&self.shared);
        }
    }
}

/// Sleeps `secs` unless the generation moves on. Returns false when the loop should end.
fn sleep(shared: &Shared, gen: u64, secs: f64) -> bool {
    if let Some(s) = &shared.sleeper {
        s(secs);
        return shared.state.lock().unwrap().generation == gen;
    }
    let deadline = std::time::Instant::now() + Duration::from_secs_f64(secs.max(0.0));
    let mut s = shared.state.lock().unwrap();
    while s.generation == gen {
        let now = std::time::Instant::now();
        if now >= deadline {
            return true;
        }
        s = shared.wake.wait_timeout(s, deadline - now).unwrap().0;
    }
    false
}

fn run(shared: &Shared, gen: u64) {
    let mut attempt = 0u32;
    loop {
        let (since, recovering) = {
            let s = shared.state.lock().unwrap();
            if s.generation != gen {
                return;
            }
            (s.last_page.as_ref().map(|p| p.version), !s.reachable)
        };
        // After an error, ask for an immediate answer so recovery shows at once.
        let result = shared
            .api
            .pending(since, if recovering { 0 } else { shared.wait });
        let (pause, should_drain, stop) = {
            let mut s = shared.state.lock().unwrap();
            if s.generation != gen {
                return;
            }
            let (pause, events, stop) = match result {
                Ok(page) => {
                    attempt = 0;
                    s.reachable = true;
                    let pause = page.retry_after.filter(|p| *p > 0.0);
                    let events = accept(&mut s, page, recovering); // "reachable again" even if nothing changed
                    (pause, events, false)
                }
                Err(Error::SignInRequired) => {
                    s.running = false;
                    (None, vec![FeedEvent::SignInRequired], true)
                }
                Err(e) => {
                    let mut events = Vec::new();
                    if s.reachable {
                        s.reachable = false;
                        events.push(FeedEvent::Unreachable);
                    }
                    let mut delay = backoff(attempt);
                    attempt += 1;
                    if let Some(asked) = e.retry_after() {
                        delay = delay.max(asked); // 429: 60 s, 503: 30 s
                    }
                    (Some(delay), events, false)
                }
            };
            let should_drain = if events.is_empty() {
                false
            } else {
                s.outbox.extend(events);
                if s.emitting {
                    false
                } else {
                    s.emitting = true;
                    true
                }
            };
            (pause, should_drain, stop)
        };
        if should_drain {
            drain_outbox(shared);
        }
        if stop {
            return;
        }
        if let Some(p) = pause {
            if !sleep(shared, gen, p) {
                return;
            }
        }
    }
}

/// Computes events to emit when the page changed, or always with `force` (the first success after an outage).
fn accept(s: &mut State, mut page: PendingPage, force: bool) -> Vec<FeedEvent> {
    page.retry_after = None;
    // Any locally removed id that the broker no longer reports can be forgotten; any still present
    // in a stale in-flight poll response is filtered out so it cannot resurrect or re-banner.
    if !s.locally_removed.is_empty() {
        s.locally_removed
            .retain(|id| page.requests.iter().any(|r| r.id == *id));
        page.requests.retain(|r| !s.locally_removed.contains(&r.id));
    }
    if !force {
        if let Some(last) = &s.last_page {
            if last.version == page.version && last.requests == page.requests {
                return Vec::new();
            }
        }
    }
    s.last_page = Some(page.clone());
    let newly: Vec<PendingRequest> = page
        .requests
        .iter()
        .filter(|r| r.notified && !s.notified_ids.contains(&r.id))
        .cloned()
        .collect();
    s.notified_ids = page
        .requests
        .iter()
        .filter(|r| r.notified)
        .map(|r| r.id.clone())
        .collect();
    let mut events = vec![FeedEvent::Page(page)];
    if !newly.is_empty() {
        events.push(FeedEvent::NewlyNotified(newly));
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::TokenProvider;
    use crate::http::{json, FakeTransport, NetError, Response};
    use std::sync::mpsc;

    struct Fixed;
    impl TokenProvider for Fixed {
        fn access_token(&self) -> Result<String, Error> {
            Ok("t".into())
        }
        fn refresh_after_401(&self) -> Result<String, Error> {
            Err(Error::SignInRequired)
        }
        fn rejected(&self, _: &str) {}
    }

    fn row(id: &str, notified: bool) -> String {
        format!(
            r#"{{"id": "{id}", "mode": "http", "created": 1, "expires": 2, "notified": {notified},
                 "actions": ["approve", "deny"], "banner_actions": ["approve", "deny"]}}"#
        )
    }

    fn page(version: i64, rows: &[String]) -> String {
        format!(
            r#"{{"version": {version}, "requests": [{}]}}"#,
            rows.join(",")
        )
    }

    /// A feed over scripted answers (one per poll; when they run out the feed is stopped), with a sleeper that
    /// records the delays it was asked for.
    type Harness = (
        PendingFeed,
        mpsc::Receiver<FeedEvent>,
        Arc<FakeTransport>,
        Arc<Mutex<Vec<f64>>>,
    );

    fn feed_over(answers: Vec<Result<Response, NetError>>) -> Harness {
        let answers = Mutex::new(answers.into_iter());
        let stopper: Arc<Mutex<Option<PendingFeed>>> = Arc::new(Mutex::new(None));
        let st = stopper.clone();
        let t = FakeTransport::new(move |r| {
            if r.url.contains("/decide") {
                return json(200, "{}");
            }
            match answers.lock().unwrap().next() {
                Some(a) => a,
                None => {
                    if let Some(f) = st.lock().unwrap().as_ref() {
                        f.stop();
                    }
                    Err(NetError)
                }
            }
        });
        let api = Arc::new(ApiClient::new("https://b", Arc::new(Fixed), t.clone()));
        let (tx, rx) = mpsc::channel();
        let tx = Mutex::new(tx);
        let slept = Arc::new(Mutex::new(Vec::new()));
        let sl = slept.clone();
        let feed = PendingFeed::with_sleeper(
            api,
            25,
            Arc::new(move |e| {
                let _ = tx.lock().unwrap().send(e);
            }),
            Some(Arc::new(move |s| sl.lock().unwrap().push(s))),
        );
        *stopper.lock().unwrap() = Some(feed.clone());
        (feed, rx, t, slept)
    }

    fn drain(feed: &PendingFeed, rx: &mpsc::Receiver<FeedEvent>) -> Vec<FeedEvent> {
        feed.start();
        let mut out = Vec::new();
        while feed.is_running() {
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(20));
        while let Ok(e) = rx.try_recv() {
            out.push(e);
        }
        out
    }

    #[test]
    fn backoff_doubles_to_thirty() {
        let v: Vec<f64> = (0..8).map(backoff).collect();
        assert_eq!(v, vec![1.0, 2.0, 4.0, 8.0, 16.0, 30.0, 30.0, 30.0]);
    }

    #[test]
    fn pages_banners_and_since() {
        let (feed, rx, t, _) = feed_over(vec![
            json(200, &page(1, &[row("a", false)])),
            json(200, &page(1, &[row("a", false)])), // unchanged: no event
            json(200, &page(2, &[row("a", true), row("b", true)])),
            json(200, &page(3, &[row("b", true)])),
        ]);
        let events = drain(&feed, &rx);
        let kinds: Vec<String> = events
            .iter()
            .map(|e| match e {
                FeedEvent::Page(p) => format!("page{}", p.version),
                FeedEvent::NewlyNotified(r) => format!(
                    "new:{}",
                    r.iter()
                        .map(|r| r.id.as_str())
                        .collect::<Vec<_>>()
                        .join(",")
                ),
                FeedEvent::Unreachable => "down".into(),
                FeedEvent::SignInRequired => "signin".into(),
            })
            .collect();
        assert_eq!(kinds, vec!["page1", "page2", "new:a,b", "page3"]);
        let urls: Vec<String> = t.requests().iter().map(|r| r.url.clone()).collect();
        assert!(urls[0].ends_with("/pending?wait=25&api=5"));
        assert!(urls[1].ends_with("/pending?since=1&wait=25&api=5"));
        assert!(urls[3].ends_with("/pending?since=2&wait=25&api=5"));
    }

    #[test]
    fn outage_backs_off_honours_retry_after_and_recovers_with_wait_zero() {
        let (feed, rx, t, slept) = feed_over(vec![
            Err(NetError),
            json(429, ""),
            json(200, &page(1, &[])),
            Ok(Response {
                status: 200,
                headers: vec![("Retry-After".into(), "7".into())],
                body: page(1, &[]).into_bytes(),
            }),
        ]);
        let events = drain(&feed, &rx);
        assert_eq!(events[0], FeedEvent::Unreachable); // once per outage
        assert!(matches!(events[1], FeedEvent::Page(_))); // recovery shows even though nothing changed
        assert_eq!(slept.lock().unwrap()[..3], [1.0, 60.0, 7.0]);
        let urls: Vec<String> = t.requests().iter().map(|r| r.url.clone()).collect();
        assert!(urls[1].ends_with("wait=0&api=5") && urls[2].ends_with("wait=0&api=5"));
        assert!(urls[3].ends_with("since=1&wait=25&api=5"));
    }

    #[test]
    fn sign_in_required_stops_the_feed() {
        let (feed, rx, _, _) = feed_over(vec![json(401, ""), json(200, &page(1, &[]))]);
        let events = drain(&feed, &rx);
        assert_eq!(events, vec![FeedEvent::SignInRequired]);
    }

    #[test]
    fn decide_drops_the_row_and_emits_a_page() {
        let (feed, rx, _, _) =
            feed_over(vec![json(200, &page(1, &[row("a", true), row("b", true)]))]);
        drain(&feed, &rx);
        assert_eq!(
            feed.decide("a", Decision::Approve, "pc", None, None),
            Ok(DecideResult::Ok)
        );
        match rx.try_recv().unwrap() {
            FeedEvent::Page(p) => assert_eq!(
                p.requests.iter().map(|r| r.id.clone()).collect::<Vec<_>>(),
                vec!["b"]
            ),
            e => panic!("{e:?}"),
        }
        feed.remove("zzz"); // not shown: nothing
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn stale_poll_does_not_resurrect_decided_row_or_rebanner() {
        use std::sync::Condvar;

        let poll_entered = Arc::new((Mutex::new(false), Condvar::new()));
        let poll_release = Arc::new((Mutex::new(false), Condvar::new()));
        let poll_n = Arc::new(Mutex::new(0u32));
        let stopper: Arc<Mutex<Option<PendingFeed>>> = Arc::new(Mutex::new(None));

        let pe = poll_entered.clone();
        let pr = poll_release.clone();
        let pn = poll_n.clone();
        let st = stopper.clone();
        let t = FakeTransport::new(move |r| {
            if r.url.contains("/decide") {
                return json(200, "{}");
            }
            let n = {
                let mut g = pn.lock().unwrap();
                *g += 1;
                *g
            };
            match n {
                1 => json(200, &page(1, &[row("a", true)])),
                2 => {
                    // Simulate an in-flight poll that snapshotted version 1 (with "a" still
                    // pending and notified) right before decide("a") ran.
                    {
                        let mut g = pe.0.lock().unwrap();
                        *g = true;
                        pe.1.notify_all();
                    }
                    let mut g = pr.0.lock().unwrap();
                    while !*g {
                        g = pr.1.wait(g).unwrap();
                    }
                    json(200, &page(1, &[row("a", true)]))
                }
                3 => json(200, &page(2, &[])),
                _ => {
                    if let Some(f) = st.lock().unwrap().as_ref() {
                        f.stop();
                    }
                    Err(NetError)
                }
            }
        });

        let api = Arc::new(ApiClient::new("https://b", Arc::new(Fixed), t));
        let (tx, rx) = mpsc::channel();
        let tx = Mutex::new(tx);
        let feed = PendingFeed::with_sleeper(
            api,
            25,
            Arc::new(move |e| {
                let _ = tx.lock().unwrap().send(e);
            }),
            Some(Arc::new(|_| {})),
        );
        *stopper.lock().unwrap() = Some(feed.clone());

        feed.start();
        // Wait for poll #2 to be in flight (so poll #1 has already been accepted).
        {
            let mut g = poll_entered.0.lock().unwrap();
            while !*g {
                g = poll_entered.1.wait(g).unwrap();
            }
        }
        assert_eq!(
            feed.decide("a", Decision::Approve, "pc", None, None),
            Ok(DecideResult::Ok)
        );
        assert!(feed.current_page().unwrap().requests.is_empty());

        // Release the stale poll #2 returning [a(notified=true)] at version 1.
        {
            let mut g = poll_release.0.lock().unwrap();
            *g = true;
            poll_release.1.notify_all();
        }
        while feed.is_running() {
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(20));

        let mut events = Vec::new();
        while let Ok(e) = rx.try_recv() {
            events.push(e);
        }
        // Banner for "a" must be emitted exactly once (never re-emitted after decide).
        let banners: Vec<_> = events
            .iter()
            .filter(|e| matches!(e, FeedEvent::NewlyNotified(_)))
            .collect();
        assert_eq!(banners.len(), 1);
        // After the local decide page (empty requests), "a" must never reappear.
        let pages: Vec<_> = events
            .iter()
            .filter_map(|e| match e {
                FeedEvent::Page(p) => Some(p.requests.len()),
                _ => None,
            })
            .collect();
        assert_eq!(pages[0], 1); // initial poll #1
        assert!(pages[1..].iter().all(|&n| n == 0));
    }

    #[test]
    fn emit_callback_may_reenter_feed_without_deadlocking() {
        let slot: Arc<Mutex<Option<PendingFeed>>> = Arc::new(Mutex::new(None));
        let sl = slot.clone();
        let stopper = slot.clone();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_c = seen.clone();

        let answers = Mutex::new(vec![json(200, &page(1, &[row("a", true)]))].into_iter());
        let t = FakeTransport::new(move |r| {
            if r.url.contains("/decide") {
                return json(200, "{}");
            }
            match answers.lock().unwrap().next() {
                Some(a) => a,
                None => {
                    if let Some(f) = stopper.lock().unwrap().as_ref() {
                        f.stop();
                    }
                    Err(NetError)
                }
            }
        });
        let api = Arc::new(ApiClient::new("https://b", Arc::new(Fixed), t));
        let feed = PendingFeed::with_sleeper(
            api,
            25,
            Arc::new(move |ev| {
                if let Some(f) = sl.lock().unwrap().as_ref() {
                    // Re-entering PendingFeed methods from emit must not deadlock.
                    let n = f.current_page().map(|p| p.requests.len()).unwrap_or(99);
                    let _ = f.is_running();
                    f.remove("not-present");
                    seen_c
                        .lock()
                        .unwrap()
                        .push((matches!(ev, FeedEvent::Page(_)), n));
                }
            }),
            Some(Arc::new(|_| {})),
        );
        *slot.lock().unwrap() = Some(feed.clone());

        feed.start();
        while feed.is_running() {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            feed.decide("a", Decision::Approve, "pc", None, None),
            Ok(DecideResult::Ok)
        );
        let got = seen.lock().unwrap().clone();
        // Initial Page(1) + NewlyNotified(1) + decide Page(0)
        assert!(got.contains(&(true, 1)));
        assert!(got.contains(&(true, 0)));
    }

    #[test]
    fn concurrent_and_reentrant_remove_preserves_fifo_event_order() {
        use std::sync::Condvar;

        let in_emit = Arc::new((Mutex::new(false), Condvar::new()));
        let release_emit = Arc::new((Mutex::new(false), Condvar::new()));
        let slot: Arc<Mutex<Option<PendingFeed>>> = Arc::new(Mutex::new(None));
        let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        let ie = in_emit.clone();
        let re = release_emit.clone();
        let sl = slot.clone();
        let stopper = slot.clone();
        let lg = log.clone();

        let answers =
            Mutex::new(vec![json(200, &page(1, &[row("a", true), row("b", false)]))].into_iter());
        let t = FakeTransport::new(move |_| match answers.lock().unwrap().next() {
            Some(a) => a,
            None => {
                if let Some(f) = stopper.lock().unwrap().as_ref() {
                    f.stop();
                }
                Err(NetError)
            }
        });
        let api = Arc::new(ApiClient::new("https://b", Arc::new(Fixed), t));
        let feed = PendingFeed::with_sleeper(
            api,
            25,
            Arc::new(move |ev| {
                let tag = match &ev {
                    FeedEvent::Page(p) => format!(
                        "page:[{}]",
                        p.requests
                            .iter()
                            .map(|r| r.id.as_str())
                            .collect::<Vec<_>>()
                            .join(",")
                    ),
                    FeedEvent::NewlyNotified(rs) => format!(
                        "new:[{}]",
                        rs.iter()
                            .map(|r| r.id.as_str())
                            .collect::<Vec<_>>()
                            .join(",")
                    ),
                    FeedEvent::Unreachable => "down".into(),
                    FeedEvent::SignInRequired => "signin".into(),
                };
                lg.lock().unwrap().push(tag.clone());
                if tag == "page:[a,b]" {
                    // Signal another thread to call remove("a") concurrently while run() is emitting.
                    {
                        let mut g = ie.0.lock().unwrap();
                        *g = true;
                        ie.1.notify_all();
                    }
                    let mut g = re.0.lock().unwrap();
                    while !*g {
                        g = re.1.wait(g).unwrap();
                    }
                    // Also call remove("b") re-entrantly from inside emit.
                    if let Some(f) = sl.lock().unwrap().as_ref() {
                        f.remove("b");
                    }
                }
            }),
            Some(Arc::new(|_| {})),
        );
        *slot.lock().unwrap() = Some(feed.clone());

        feed.start();
        {
            let mut g = in_emit.0.lock().unwrap();
            while !*g {
                g = in_emit.1.wait(g).unwrap();
            }
        }
        // Concurrent UI-thread remove("a"): must queue behind run()'s batch, never overtake it.
        feed.remove("a");
        {
            let mut g = release_emit.0.lock().unwrap();
            *g = true;
            release_emit.1.notify_all();
        }
        while feed.is_running() {
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(20));

        assert_eq!(
            *log.lock().unwrap(),
            vec!["page:[a,b]", "new:[a]", "page:[b]", "page:[]"]
        );
    }

    #[test]
    fn stop_clears_queued_outbox_events_from_old_generation() {
        use std::sync::Condvar;

        let in_emit = Arc::new((Mutex::new(false), Condvar::new()));
        let release_emit = Arc::new((Mutex::new(false), Condvar::new()));
        let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        let ie = in_emit.clone();
        let re = release_emit.clone();
        let lg = log.clone();

        let answers = Mutex::new(vec![json(200, &page(1, &[row("a", true)]))].into_iter());
        let t = FakeTransport::new(move |_| match answers.lock().unwrap().next() {
            Some(a) => a,
            None => Err(NetError),
        });
        let api = Arc::new(ApiClient::new("https://b", Arc::new(Fixed), t));
        let feed = PendingFeed::with_sleeper(
            api,
            25,
            Arc::new(move |ev| {
                let tag = match ev {
                    FeedEvent::Page(_) => "page",
                    FeedEvent::NewlyNotified(_) => "new",
                    FeedEvent::Unreachable => "down",
                    FeedEvent::SignInRequired => "signin",
                };
                lg.lock().unwrap().push(tag.into());
                if tag == "page" {
                    {
                        let mut g = ie.0.lock().unwrap();
                        *g = true;
                        ie.1.notify_all();
                    }
                    let mut g = re.0.lock().unwrap();
                    while !*g {
                        g = re.1.wait(g).unwrap();
                    }
                }
            }),
            Some(Arc::new(|_| {})),
        );

        feed.start();
        {
            let mut g = in_emit.0.lock().unwrap();
            while !*g {
                g = in_emit.1.wait(g).unwrap();
            }
        }
        // Stop while NewlyNotified is still sitting in the outbox.
        feed.stop();
        {
            let mut g = release_emit.0.lock().unwrap();
            *g = true;
            release_emit.1.notify_all();
        }
        std::thread::sleep(Duration::from_millis(30));

        assert_eq!(*log.lock().unwrap(), vec!["page"]);
    }

    #[test]
    fn a_changed_review_refreshes_the_list_at_once() {
        let t = FakeTransport::new(|r| {
            if r.url.contains("/decide") {
                json(409, "{}")
            } else {
                json(200, &page(5, &[row("a", true)]))
            }
        });
        let api = Arc::new(ApiClient::new("https://b", Arc::new(Fixed), t.clone()));
        let (tx, rx) = mpsc::channel();
        let tx = Mutex::new(tx);
        let feed = PendingFeed::new(
            api,
            25,
            Arc::new(move |e| {
                let _ = tx.lock().unwrap().send(e);
            }),
        );
        let reviewed = Reviewed {
            digest: "a".repeat(64),
            confirmed: false,
        };
        // not started: only the refresh asks for the list
        assert_eq!(
            feed.decide("a", Decision::Approve, "pc", Some(&reviewed), None),
            Ok(DecideResult::Changed)
        );
        match rx.try_recv().unwrap() {
            FeedEvent::Page(p) => assert_eq!(p.version, 5),
            e => panic!("{e:?}"),
        }
        let urls: Vec<String> = t.requests().iter().map(|r| r.url.clone()).collect();
        assert_eq!(urls.len(), 2);
        assert!(urls[1].ends_with("/pending?wait=0&api=5"));
        assert_eq!(feed.current_page().map(|p| p.version), Some(5));
    }

    #[test]
    fn a_refresh_never_rolls_the_list_back() {
        let (feed, rx, _, _) = feed_over(vec![json(200, &page(9, &[row("a", true)]))]);
        drain(&feed, &rx);
        // the refresh answers an older version than the one shown: dropped
        let t = FakeTransport::new(|_| json(200, &page(8, &[])));
        let api = Arc::new(ApiClient::new("https://b", Arc::new(Fixed), t));
        let older = PendingFeed {
            shared: Arc::new(Shared {
                api,
                emit: feed.shared.emit.clone(),
                wait: 25,
                state: Mutex::new(State {
                    generation: 0,
                    running: false,
                    last_page: feed.current_page(),
                    notified_ids: HashSet::new(),
                    locally_removed: HashSet::new(),
                    reachable: true,
                    outbox: VecDeque::new(),
                    emitting: false,
                }),
                wake: Condvar::new(),
                sleeper: None,
            }),
        };
        older.refresh_now();
        assert_eq!(older.current_page().map(|p| p.version), Some(9));
        assert!(rx.try_recv().is_err());
    }
}
