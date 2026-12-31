//! The choices the approval page used to be the only place for (approver API level 5, a row's `choices`), and what
//! the approver picks in the window: remember or replace a host key, shorten a session's limits, approve a plan for
//! less time, pick a proposal's entries and shorten their expiry. A port of the kit's `PageChoices.swift`. Every
//! label is the broker's plain text; the broker checks each pick again, exactly as it does for the page's form.

use std::collections::BTreeSet;

use serde::Deserialize;
use serde_json::{Map, Value};

use crate::models::Review;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ChoiceOption {
    pub value: String,
    pub label: String,
}

/// A remote command on a host whose key is new or changed: `once`, and `remember` (a new host or port) or `replace`
/// (a changed key) where the credential can store it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ExecHost {
    pub options: Vec<ChoiceOption>,
    #[serde(default)]
    pub not_offered: Option<String>,
    /// The question asked before a pinned key is replaced.
    #[serde(default)]
    pub replace_confirm: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct Range {
    pub min: i64,
    pub max: i64,
}

/// A session's limits, which may only be shortened: the request's own are the most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct SessionLimits {
    pub ttl_s: Range,
    pub max_calls: Range,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct PlanDuration {
    pub seconds: i64,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Entry {
    pub index: i64,
    pub label: String,
}

/// A row's `choices`: only the keys that apply to the request are set.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
pub struct PageChoices {
    #[serde(default)]
    pub exec_host: Option<ExecHost>,
    #[serde(default)]
    pub session_limits: Option<SessionLimits>,
    /// A plan: the requested length first, then the standard shorter ones.
    #[serde(default)]
    pub plan_durations: Option<Vec<PlanDuration>>,
    /// A guidance or policy proposal's entries; at least one is applied.
    #[serde(default)]
    pub entries: Option<Vec<Entry>>,
    /// The question asked instead of the review's when only some entries are picked.
    #[serde(default)]
    pub apply_confirm: Option<String>,
    /// A policy proposal: "" keeps each entry's own expiry, a number of days only shortens it.
    #[serde(default)]
    pub rules_expiry: Option<Vec<ChoiceOption>>,
}

impl PageChoices {
    pub fn is_empty(&self) -> bool {
        self.exec_host.is_none()
            && self.session_limits.is_none()
            && self.plan_durations.as_ref().is_none_or(Vec::is_empty)
            && self.entries.as_ref().is_none_or(Vec::is_empty)
            && self.rules_expiry.as_ref().is_none_or(Vec::is_empty)
    }

    fn entry_indexes(&self) -> BTreeSet<i64> {
        self.entries.iter().flatten().map(|e| e.index).collect()
    }
}

/// What the approver picked, starting from the page's most literal choice (approve once, the request's own limits
/// and length, every entry with its own expiry). Only what differs from that is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChoicePicks {
    pub exec_host: String,
    pub ttl_s: Option<i64>,
    pub max_calls: Option<i64>,
    pub plan_granted_s: Option<i64>,
    pub apply: BTreeSet<i64>,
    pub rules_expiry: String,
}

impl ChoicePicks {
    pub fn new(c: Option<&PageChoices>) -> ChoicePicks {
        ChoicePicks {
            exec_host: "once".into(),
            ttl_s: c.and_then(|c| c.session_limits).map(|l| l.ttl_s.max),
            max_calls: c.and_then(|c| c.session_limits).map(|l| l.max_calls.max),
            plan_granted_s: c
                .and_then(|c| c.plan_durations.as_ref())
                .and_then(|d| d.first())
                .map(|d| d.seconds),
            apply: c.map(PageChoices::entry_indexes).unwrap_or_default(),
            rules_expiry: String::new(),
        }
    }

    /// The picked entries the request offers (a pick it no longer offers is dropped).
    pub fn picked(&self, c: &PageChoices) -> BTreeSet<i64> {
        self.apply
            .intersection(&c.entry_indexes())
            .copied()
            .collect()
    }

    /// Only some of the entries are picked.
    pub fn partial(&self, c: &PageChoices) -> bool {
        let all = c.entry_indexes();
        !all.is_empty() && self.picked(c) != all
    }

    /// Replacing the pinned key is picked, offered, and has the broker's question to ask first (without it, it is
    /// never sent).
    fn replacing(&self, c: &PageChoices) -> bool {
        self.exec_host == "replace"
            && c.exec_host.as_ref().is_some_and(|ex| {
                ex.options.iter().any(|o| o.value == "replace")
                    && ex.replace_confirm.as_deref().is_some_and(|q| !q.is_empty())
            })
    }

    fn host_offered(&self, c: &PageChoices) -> bool {
        c.exec_host
            .as_ref()
            .is_some_and(|ex| ex.options.iter().any(|o| o.value == self.exec_host))
    }

    /// Whether these picks can be approved: at least one offered entry when there are entries, and a host-key pick
    /// the request offers.
    pub fn valid(&self, c: &PageChoices) -> bool {
        let entries_ok = c.entry_indexes().is_empty() || !self.picked(c).is_empty();
        let host_ok = match self.exec_host.as_str() {
            "once" => true,
            "replace" => self.replacing(c),
            _ => self.host_offered(c),
        };
        entries_ok && host_ok
    }

    /// The `/decide` body's `choices`: only what differs from the page's most literal choice (empty: none).
    pub fn wire(&self, c: &PageChoices) -> Map<String, Value> {
        let mut out = Map::new();
        if self.exec_host == "replace" {
            if self.replacing(c) {
                out.insert("exec_host".into(), "replace".into());
                // the dialog asked `replace_confirm` (`questions`)
                out.insert("confirm_replace".into(), true.into());
            }
        } else if self.exec_host != "once" && self.host_offered(c) {
            out.insert("exec_host".into(), self.exec_host.clone().into());
        }
        if let Some(lim) = c.session_limits {
            let mut l = Map::new();
            if let Some(t) = self
                .ttl_s
                .filter(|t| *t != lim.ttl_s.max && *t >= lim.ttl_s.min && *t <= lim.ttl_s.max)
            {
                l.insert("ttl_s".into(), t.into());
            }
            if let Some(m) = self.max_calls.filter(|m| {
                *m != lim.max_calls.max && *m >= lim.max_calls.min && *m <= lim.max_calls.max
            }) {
                l.insert("max_calls".into(), m.into());
            }
            if !l.is_empty() {
                out.insert("session_limits".into(), Value::Object(l));
            }
        }
        if let (Some(durs), Some(s)) = (&c.plan_durations, self.plan_granted_s) {
            if durs.first().map(|d| d.seconds) != Some(s) && durs.iter().any(|d| d.seconds == s) {
                out.insert("plan_granted_s".into(), s.into());
            }
        }
        let picked = self.picked(c);
        if self.partial(c) && !picked.is_empty() {
            out.insert(
                "apply".into(),
                picked
                    .into_iter()
                    .map(Value::from)
                    .collect::<Vec<_>>()
                    .into(),
            );
        }
        if let Some(ex) = &c.rules_expiry {
            if !self.rules_expiry.is_empty() && ex.iter().any(|o| o.value == self.rules_expiry) {
                out.insert("rules_expiry".into(), self.rules_expiry.clone().into());
            }
        }
        out
    }

    /// The questions to ask before approving with these picks: the review's own, except that replacing a pinned
    /// key asks `replace_confirm` and picking only some entries asks `apply_confirm` in its place (both, should both
    /// apply; `confirmed: true` answers either, as on the page).
    pub fn questions(&self, c: Option<&PageChoices>, review: Option<&Review>) -> Vec<String> {
        let mut asked = Vec::new();
        if let Some(c) = c {
            if self.replacing(c) {
                asked.extend(c.exec_host.as_ref().and_then(|e| e.replace_confirm.clone()));
            }
            if self.partial(c) {
                asked.extend(c.apply_confirm.clone().filter(|q| !q.is_empty()));
            }
        }
        if asked.is_empty() {
            asked.extend(review.and_then(|r| r.confirm.clone()));
        }
        asked.retain(|q| !q.is_empty());
        asked
    }

    /// The Approve button's title for these picks: the host-key option's own words ("Approve and remember"), or
    /// "Apply N of M" for some of a proposal's entries; else `fallback` (the review's label).
    pub fn approve_label(&self, c: Option<&PageChoices>, fallback: &str) -> String {
        let Some(c) = c else {
            return fallback.into();
        };
        if self.exec_host != "once" {
            if let Some(o) = c
                .exec_host
                .as_ref()
                .and_then(|ex| ex.options.iter().find(|o| o.value == self.exec_host))
            {
                return o.label.clone();
            }
        }
        if self.partial(c) {
            return format!(
                "Apply {} of {}",
                self.picked(c).len(),
                c.entry_indexes().len()
            );
        }
        fallback.into()
    }
}

/// A session's time limit as the approver reads it: whole minutes or hours when it is one, else minutes and
/// seconds (never rounded down, so the label is never shorter than what is approved).
pub fn ttl_label(seconds: i64) -> String {
    if seconds < 60 {
        format!("{seconds} s")
    } else if seconds % 3600 == 0 {
        format!("{} hr", seconds / 3600)
    } else if seconds % 60 == 0 {
        format!("{} min", seconds / 60)
    } else {
        format!("{} min {} s", seconds / 60, seconds % 60)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn opt(v: &str, l: &str) -> ChoiceOption {
        ChoiceOption {
            value: v.into(),
            label: l.into(),
        }
    }

    fn all_kinds() -> PageChoices {
        serde_json::from_value(json!({
            "exec_host": {"options": [{"value": "once", "label": "Approve once"},
                                      {"value": "remember", "label": "Approve and remember"}],
                          "not_offered": null},
            "session_limits": {"ttl_s": {"min": 60, "max": 900}, "max_calls": {"min": 1, "max": 50}},
            "plan_durations": [{"seconds": 3600, "label": "1h"}, {"seconds": 900, "label": "15m"}],
            "entries": [{"index": 0, "label": "a"}, {"index": 1, "label": "b"}],
            "apply_confirm": "Only these?",
            "rules_expiry": [{"value": "", "label": "As proposed"}, {"value": "30", "label": "30 days"}]
        }))
        .unwrap()
    }

    #[test]
    fn only_what_differs_and_is_offered_is_sent() {
        let c = all_kinds();
        assert!(!c.is_empty());
        assert!(PageChoices::default().is_empty());
        let mut p = ChoicePicks::new(Some(&c));
        assert!(p.wire(&c).is_empty());
        assert_eq!((p.ttl_s, p.plan_granted_s), (Some(900), Some(3600)));
        p.exec_host = "remember".into();
        p.ttl_s = Some(300);
        p.max_calls = Some(51); // past the request's own: never sent
        p.plan_granted_s = Some(900);
        p.apply = [1].into();
        p.rules_expiry = "30".into();
        assert_eq!(
            Value::Object(p.wire(&c)),
            json!({"exec_host": "remember", "session_limits": {"ttl_s": 300}, "plan_granted_s": 900,
                   "apply": [1], "rules_expiry": "30"})
        );
        p.exec_host = "replace".into(); // not offered here
        assert!(!p.wire(&c).contains_key("exec_host"));
        assert!(!p.valid(&c));
        p.exec_host = "once".into();
        p.apply = [].into();
        assert!(!p.valid(&c));
        assert!(!p.wire(&c).contains_key("apply"));
        p.apply = [1, 99].into(); // an entry it does not offer is dropped
        assert_eq!(p.wire(&c)["apply"], json!([1]));
        p.apply = [99].into();
        assert!(!p.valid(&c));
        // limits the wrong way round are never sent
        let mut odd = c.clone();
        odd.session_limits = Some(SessionLimits {
            ttl_s: Range { min: 900, max: 60 },
            max_calls: Range { min: 5, max: 1 },
        });
        let mut q = ChoicePicks::new(Some(&odd));
        q.ttl_s = Some(900);
        q.max_calls = Some(5);
        assert!(!q.wire(&odd).contains_key("session_limits"));
    }

    #[test]
    fn a_replace_asks_the_brokers_question_and_needs_it() {
        let review = Review {
            text: "t".into(),
            approve_label: "Approve once".into(),
            confirm: Some("The host key CHANGED. Approve once anyway?".into()),
            digest: "d".into(),
        };
        let ex = |q: Option<&str>| PageChoices {
            exec_host: Some(ExecHost {
                options: vec![opt("once", "Once"), opt("replace", "Replace")],
                not_offered: None,
                replace_confirm: q.map(Into::into),
            }),
            ..PageChoices::default()
        };
        let c = ex(Some("Replace it and run this command?"));
        let mut p = ChoicePicks::new(Some(&c));
        assert_eq!(
            p.questions(Some(&c), Some(&review)),
            vec!["The host key CHANGED. Approve once anyway?"]
        );
        p.exec_host = "replace".into();
        assert_eq!(
            p.questions(Some(&c), Some(&review)),
            vec!["Replace it and run this command?"]
        );
        assert_eq!(
            Value::Object(p.wire(&c)),
            json!({"exec_host": "replace", "confirm_replace": true})
        );
        for q in [None, Some("")] {
            let c = ex(q);
            assert!(p.wire(&c).is_empty() && !p.valid(&c));
            assert_eq!(
                p.questions(Some(&c), Some(&review)),
                vec!["The host key CHANGED. Approve once anyway?"]
            );
        }
    }

    #[test]
    fn some_entries_ask_the_brokers_question_and_labels_follow_the_picks() {
        let c = all_kinds();
        let review = Review {
            text: "t".into(),
            approve_label: "Apply all 2".into(),
            confirm: Some("Apply all 2?".into()),
            digest: "d".into(),
        };
        let mut p = ChoicePicks::new(Some(&c));
        assert_eq!(p.questions(Some(&c), Some(&review)), vec!["Apply all 2?"]);
        assert_eq!(p.approve_label(Some(&c), "Apply all 2"), "Apply all 2");
        p.apply = [0].into();
        assert_eq!(p.questions(Some(&c), Some(&review)), vec!["Only these?"]);
        assert_eq!(p.approve_label(Some(&c), "Apply all 2"), "Apply 1 of 2");
        p.apply = [0, 1].into();
        p.exec_host = "remember".into();
        assert_eq!(
            p.approve_label(Some(&c), "Approve once"),
            "Approve and remember"
        );
        assert_eq!(p.approve_label(None, "Approve"), "Approve");
        assert!(ChoicePicks::new(None).questions(None, None).is_empty());
        // a replace and some entries at once (no broker sends that today): both are asked
        let mut both = c.clone();
        both.exec_host = Some(ExecHost {
            options: vec![ChoiceOption {
                value: "replace".into(),
                label: "Replace".into(),
            }],
            not_offered: None,
            replace_confirm: Some("Replace it?".into()),
        });
        p.exec_host = "replace".into();
        p.apply = [1].into();
        assert_eq!(
            p.questions(Some(&both), Some(&review)),
            vec!["Replace it?", "Only these?"]
        );
    }

    #[test]
    fn ttl_labels_never_round_down() {
        assert_eq!(ttl_label(30), "30 s");
        assert_eq!(ttl_label(90), "1 min 30 s");
        assert_eq!(ttl_label(900), "15 min");
        assert_eq!(ttl_label(7200), "2 hr");
    }
}
