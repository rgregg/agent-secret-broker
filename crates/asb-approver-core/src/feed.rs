//! The long-poll loop over `GET /v1/approver/pending`, on its own thread.

use crate::api::ApiClient;
use crate::error::Error;
use crate::models::{DecideResult, Decision, PendingPage, PendingRequest, Reviewed};
use std::collections::HashSet;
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
    reachable: bool,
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
                    reachable: true,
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
    ) -> Result<DecideResult, Error> {
        let result = self.shared.api.decide(id, decision, device, reviewed)?;
        match result {
            DecideResult::Refused => {}
            // The review changed while it was shown: fetch the list now, so the new review (or its hold) shows
            // without waiting for the long poll.
            DecideResult::Changed => self.refresh_now(),
            _ => self.remove(id),
        }
        Ok(result)
    }

    /// Fetches the pending list at once (no wait) and emits it if it changed. Errors are left to the loop; a
    /// page older than the one shown (the long poll answered first) is dropped.
    pub fn refresh_now(&self) {
        let Ok(page) = self.shared.api.pending(None, 0) else {
            return;
        };
        let mut s = self.shared.state.lock().unwrap();
        if s.last_page
            .as_ref()
            .is_some_and(|l| page.version < l.version)
        {
            return;
        }
        accept(&self.shared, &mut s, page, false);
    }

    /// Drops a row locally and emits the page without it (no-op if it is not shown).
    pub fn remove(&self, id: &str) {
        let mut s = self.shared.state.lock().unwrap();
        let Some(page) = s.last_page.as_mut() else {
            return;
        };
        if !page.requests.iter().any(|r| r.id == id) {
            return;
        }
        page.requests.retain(|r| r.id != id);
        let page = page.clone();
        s.notified_ids.remove(id);
        (self.shared.emit)(FeedEvent::Page(page));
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
        let pause = {
            let mut s = shared.state.lock().unwrap();
            if s.generation != gen {
                return;
            }
            match result {
                Ok(page) => {
                    attempt = 0;
                    s.reachable = true;
                    let pause = page.retry_after.filter(|p| *p > 0.0);
                    accept(shared, &mut s, page, recovering); // "reachable again" even if nothing changed
                    pause
                }
                Err(Error::SignInRequired) => {
                    s.running = false;
                    (shared.emit)(FeedEvent::SignInRequired);
                    return;
                }
                Err(e) => {
                    if s.reachable {
                        s.reachable = false;
                        (shared.emit)(FeedEvent::Unreachable);
                    }
                    let mut delay = backoff(attempt);
                    attempt += 1;
                    if let Some(asked) = e.retry_after() {
                        delay = delay.max(asked); // 429: 60 s, 503: 30 s
                    }
                    Some(delay)
                }
            }
        };
        if let Some(p) = pause {
            if !sleep(shared, gen, p) {
                return;
            }
        }
    }
}

/// Emits the page when it changed, or always with `force` (the first success after an outage).
fn accept(shared: &Shared, s: &mut State, mut page: PendingPage, force: bool) {
    page.retry_after = None;
    if !force {
        if let Some(last) = &s.last_page {
            if last.version == page.version && last.requests == page.requests {
                return;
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
    (shared.emit)(FeedEvent::Page(page));
    if !newly.is_empty() {
        (shared.emit)(FeedEvent::NewlyNotified(newly));
    }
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
        assert!(urls[0].ends_with("/pending?wait=25&api=2"));
        assert!(urls[1].ends_with("/pending?since=1&wait=25&api=2"));
        assert!(urls[3].ends_with("/pending?since=2&wait=25&api=2"));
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
        assert!(urls[1].ends_with("wait=0&api=2") && urls[2].ends_with("wait=0&api=2"));
        assert!(urls[3].ends_with("since=1&wait=25&api=2"));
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
            feed.decide("a", Decision::Approve, "pc", None),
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
            feed.decide("a", Decision::Approve, "pc", Some(&reviewed)),
            Ok(DecideResult::Changed)
        );
        match rx.try_recv().unwrap() {
            FeedEvent::Page(p) => assert_eq!(p.version, 5),
            e => panic!("{e:?}"),
        }
        let urls: Vec<String> = t.requests().iter().map(|r| r.url.clone()).collect();
        assert_eq!(urls.len(), 2);
        assert!(urls[1].ends_with("/pending?wait=0&api=2"));
        assert_eq!(feed.current_page().map(|p| p.version), Some(5));
    }
}
