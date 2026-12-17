//! Presence beats: tells the broker when the user is really at this computer, so the push can wait.
//!
//! The app decides "active" (banners allowed, Do Not Disturb off, screen unlocked, input within 120 s) every
//! `INTERVAL`. `Gate` turns that into beats: every tick while active, `active: false` once on the transition.
//! `BeatSender` sends them one at a time: at most one beat is in flight and at most one waits behind it; a newer
//! state replaces the waiting beat, and a waiting `true` older than `STALE` is dropped when its turn comes. An
//! outage therefore never piles beats up to burst out on recovery.

use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

pub const INTERVAL: Duration = Duration::from_secs(10);
pub const IDLE_LIMIT: Duration = Duration::from_secs(120);
pub const STALE: Duration = Duration::from_secs(10);

#[derive(Debug, Default)]
pub struct Gate {
    last_active: Option<bool>,
}

impl Gate {
    /// The beat to send for this tick, if any.
    pub fn tick(&mut self, active: bool) -> Option<bool> {
        let beat = if active {
            Some(true)
        } else if self.last_active != Some(false) {
            Some(false)
        } else {
            None
        };
        self.last_active = Some(active);
        beat
    }

    pub fn reset(&mut self) {
        self.last_active = None;
    }
}

struct Slot {
    waiting: Option<(bool, Instant)>,
    closed: bool,
}

/// Sends beats on its own thread. Dropping it lets a waiting beat go out, then the thread ends.
pub struct BeatSender {
    slot: Arc<(Mutex<Slot>, Condvar)>,
}

impl BeatSender {
    pub fn new(send: impl Fn(bool) + Send + 'static) -> BeatSender {
        let slot = Arc::new((
            Mutex::new(Slot {
                waiting: None,
                closed: false,
            }),
            Condvar::new(),
        ));
        let s = slot.clone();
        std::thread::Builder::new()
            .name("asb-presence".into())
            .spawn(move || loop {
                let next = {
                    let (m, cv) = &*s;
                    let mut g = m.lock().unwrap();
                    loop {
                        if let Some(n) = g.waiting.take() {
                            break n;
                        }
                        if g.closed {
                            return;
                        }
                        g = cv.wait(g).unwrap();
                    }
                };
                let (active, queued_at) = next;
                if active && queued_at.elapsed() > STALE {
                    continue; // stale presence: the next tick sends a fresh one
                }
                send(active);
            })
            .expect("spawn the presence thread");
        BeatSender { slot }
    }

    /// Queues a beat; the latest state replaces one already waiting.
    pub fn enqueue(&self, active: bool) {
        let (m, cv) = &*self.slot;
        m.lock().unwrap().waiting = Some((active, Instant::now()));
        cv.notify_all();
    }

    /// Forgets a waiting beat (sends nothing).
    pub fn clear(&self) {
        self.slot.0.lock().unwrap().waiting = None;
    }
}

impl Drop for BeatSender {
    fn drop(&mut self) {
        let (m, cv) = &*self.slot;
        m.lock().unwrap().closed = true;
        cv.notify_all();
    }
}

/// The display ack for a banner the Linux app just posted at critical urgency (GNotification priority `Urgent`).
/// GNOME Shell shows critical banners even with Do Not Disturb on, but this errs toward sending the push: with Do
/// Not Disturb on (when the app also counts as away) or this app's banners off, the ack says `Silenced`. Outside
/// GNOME (no settings to read) nothing is known.
pub fn linux_alert(
    gnome: bool,
    app_banners_allowed: bool,
    do_not_disturb: bool,
) -> crate::api::Alert {
    use crate::api::Alert;
    match (gnome, app_banners_allowed, do_not_disturb) {
        (false, _, _) => Alert::Unknown,
        (true, true, false) => Alert::Shown,
        (true, _, _) => Alert::Silenced,
    }
}

/// Sends the display ack for a banner just posted: whether the broker now holds the other notifications. Best
/// effort: an error (or a device label the broker would refuse) means no ack, so the push goes out after `ack_s`.
pub fn ack_posted(
    api: &crate::api::ApiClient,
    id: &str,
    device: &str,
    alert: crate::api::Alert,
) -> bool {
    api.displayed(id, device, alert).unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_alerts() {
        use crate::api::Alert;
        assert_eq!(linux_alert(true, true, false), Alert::Shown);
        assert_eq!(linux_alert(true, true, true), Alert::Silenced);
        assert_eq!(linux_alert(true, false, false), Alert::Silenced);
        assert_eq!(linux_alert(false, true, false), Alert::Unknown);
    }

    #[test]
    fn gate_beats_while_active_and_once_on_leaving() {
        let mut g = Gate::default();
        let beats: Vec<Option<bool>> = [true, true, false, false, true, false]
            .iter()
            .map(|a| g.tick(*a))
            .collect();
        assert_eq!(
            beats,
            vec![
                Some(true),
                Some(true),
                Some(false),
                None,
                Some(true),
                Some(false)
            ]
        );
        let mut g = Gate::default();
        assert_eq!(g.tick(false), Some(false)); // the first state is always reported
        g.reset();
        assert_eq!(g.tick(false), Some(false));
    }

    #[test]
    fn a_newer_beat_replaces_the_waiting_one_and_false_goes_out_on_drop() {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let s2 = sent.clone();
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let r2 = release.clone();
        let sender = BeatSender::new(move |a| {
            // the first beat blocks until released, so the next ones queue behind it
            let (m, cv) = &*r2;
            let mut g = m.lock().unwrap();
            while !*g {
                g = cv.wait(g).unwrap();
            }
            s2.lock().unwrap().push(a);
        });
        sender.enqueue(true);
        std::thread::sleep(Duration::from_millis(50)); // in flight
        sender.enqueue(true);
        sender.enqueue(false); // replaces the waiting true
        drop(sender);
        {
            let (m, cv) = &*release;
            *m.lock().unwrap() = true;
            cv.notify_all();
        }
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(*sent.lock().unwrap(), vec![true, false]);
    }
}
