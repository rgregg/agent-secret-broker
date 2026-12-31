"""Request history, derived from the audit log.

The audit log stays the only record. This module reads it incrementally and
folds the events that share a request id into one row (what was asked, risk,
how it ended, who decided). Values never appear: the audit log does not hold
them, and URLs are shown without their query string.
"""
import json
import os
import re
import threading
import urllib.parse
from collections import OrderedDict

from . import audit as audit_mod
from . import sessionrules

OUTCOMES = ("pending", "approved", "auto-approved", "denied", "expired", "failed", "unreachable")
_FINAL = ("approved", "denied", "expired", "failed")

# Fields kept per event for the detail view. A whitelist, not a copy: anything
# not named here (urls, argv, bodies, anything unforeseen) never reaches a page.
_EV_KEYS = ("reason", "reasons", "model", "risk", "error", "via", "channel", "decision", "yolo", "yolo_risk", "yolo_until", "yolo_by", "yolo_waiting",
            "approver", "approver_peer", "approver_ip", "always_requested", "always_kind", "latency_ms",
            "duration_ms", "upstream_status", "response_bytes", "secret", "vars", "kind",
            "to_peer", "auto_max", "ssh_fingerprint", "sign_bytes", "value_bytes", "op",
            "item", "field", "key", "hosts", "hosts_added", "hosts_removed", "tls_mode", "pins_before", "pins_after", "grant_id", "scope", "secrets", "grant_minutes",
            "grant_left_s", "expires_at", "created_by", "max_risk", "risk_level",
            "host_bound", "host_fp", "host_type", "host_name", "claimed_dest", "suggested_dest", "forwarding", "host_lines",
            "server_name", "server_name_outcome", "old_fps", "stage", "label", "auth_precheck",
            "always_bound", "script_command", "late_level", "rule_id", "rule_name", "account", "rule_host", "ssh_rule_requested", "decision_source",
            # guidance proposals: names, counts, lengths and hash prefixes; never text
            "entry_names", "entry_lengths", "entry_sha256", "applied", "denied", "failed",
            "applied_names", "denied_names", "failed_names", "failed_classes", "count", "retry",
            # policy proposals: entry labels and counts; never a note or guidance text
            "rule_count", "readonly_count", "guidance_count", "rules_expiry",
            # credential requests: kind, hosts and counts; never the purpose text or any value
            "cred_kind", "cred_mode", "purpose_length", "purpose_sha256", "edited", "requested_name",
            "var_names", "no_hosts",
            # root commands: the directory, who asked and the word count (the command itself is the row's argv)
            "cwd", "invoker", "argc", "target_user",
            # per-client credentials: whose request it was and whom a rule created from it applies to
            "client_id", "client_name", "rule_client",
            # plans: ids, counts, lengths and hash prefixes; never the task, description or any rule text
            "plan_id", "plan_rules", "plan_tier", "plan_left_s", "manifest_hash", "rules_hash", "requested_s",
            "task_length", "task_sha256", "description_length", "description_sha256", "granted_s", "rules",
            "names", "rule", "uses_left_rule", "uses_left_plan", "left_s", "cause", "suppressed",
            # http sessions: public prefix, manifest and counters; never an id, cookie or value
            "session", "methods", "ttl_s", "max_calls", "calls", "left_s", "reason_class", "lifetime_s",
            "unused", "shortened", "revoked_by", "suppressed",
            # remote commands: where, size and hash of a script, and the outcome as counts and a fixed label; never output
            "host", "port", "interpreter", "script_len", "script_digest", "exit_code", "stdout_bytes",
            "stderr_bytes", "truncated", "label",
            # held WebSocket messages: the type, size and a hash prefix; never the message
            "message_type", "message_bytes", "message_sha256",
            # approval options: which kind of timed grant, its pinned server, ceiling and a hash prefix of the request
            "grant_kind", "grant_mode", "grant_target", "grant_max_risk", "grant_match", "grant_covers_hidden_scripts")
_WORD_RE = re.compile(r"^[a-z_]{1,32}$")


def _word(v):
    """A fixed class name (rejected, forbidden_word, ...) or None; never free text."""
    return v if isinstance(v, str) and _WORD_RE.match(v) else None


_MAX_EVENTS = 60            # per request
# A first read covers at most the last WINDOW_BYTES of the log (as the agent audit API's index does): about 85,000
# records, several times what `max_requests` rows need. A request whose `requested` event is older is not shown.
WINDOW_BYTES = 64 * 1024 * 1024
_ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")


def valid_id(rid):
    """Request ids are url-safe tokens; anything else is not looked up."""
    return isinstance(rid, str) and bool(_ID_RE.match(rid))


def _clean(v, depth=0):
    if isinstance(v, str):
        return "".join(ch if ch.isprintable() else " " for ch in v)[:300]
    if isinstance(v, (bool, int, float)) or v is None:
        return v
    if isinstance(v, (list, tuple)) and depth == 0:
        return [_clean(x, 1) for x in v[:30]]
    return None


def _pins(v):
    """A pin list from an audit record: only 64-hex-digit strings survive (at most 20)."""
    if not isinstance(v, list):
        return None
    return [x for x in v[:20] if isinstance(x, str) and len(x) == 64 and all(c in "0123456789abcdef" for c in x)]


def _clean_argv(v):
    """argv for a page: like `_clean`, but a newline or tab is shown as <U+000A> / <U+0009> instead of
    becoming a space. To a shell a newline inside a quoted word separates commands, so rendering it as a
    space would show a different command than the one that ran."""
    if isinstance(v, (list, tuple)):
        return [_clean(x.replace("\n", "<U+000A>").replace("\t", "<U+0009>") if isinstance(x, str) else x, 1)
                for x in v[:30]]
    return _clean(v)


def _scripts(rec):
    """[{path, size, sha}] from a `requested` record: path, size and hash only (the
    text is not in the audit log; it is kept in the request-details store)."""
    paths = rec.get("script_paths")
    if not isinstance(paths, list):
        return []
    sizes, shas = rec.get("script_sizes") or [], rec.get("script_sha256") or []
    return [{"path": _clean(p), "size": sizes[i] if i < len(sizes) else None,
             "sha": (shas[i] if i < len(shas) and isinstance(shas[i], str) else "")[:12]}
            for i, p in enumerate(paths[:5])]


def _aliases(v):
    """{former name: credential name} from a `requested` record, cleaned; {} when there is none."""
    if not isinstance(v, dict):
        return {}
    return {_clean(k): _clean(c) for k, c in list(v.items())[:10] if isinstance(k, str) and isinstance(c, str)}


def _short_url(url):
    if not url:
        return None
    u = urllib.parse.urlsplit(url)
    return f"{u.scheme}://{u.netloc}{u.path}" + ("?..." if u.query else "")


class History:
    def __init__(self, path, max_requests=5000, window=WINDOW_BYTES):
        self._path = path
        self._max = max_requests
        self._window = window
        self._lock = threading.Lock()
        self._rows = OrderedDict()
        self._events = {}               # request id -> [whitelisted event dicts]
        self._pos = 0
        self._ino = None

    def _reset(self):
        self._rows.clear()
        self._events.clear()
        self._pos = 0

    def refresh(self):
        """Fold any new audit lines into the index. Cheap when nothing changed."""
        if not self._path or not os.path.exists(self._path):
            return
        with self._lock:
            st = os.stat(self._path)
            if st.st_ino != self._ino or st.st_size < self._pos:   # rotated / truncated
                self._reset()
                self._ino = st.st_ino
            if self._pos == 0 and st.st_size > self._window:
                # first read of a large log: only its tail can hold the newest `max_requests` requests
                self._pos = audit_mod.skip_partial_line(self._path, st.st_size - self._window)
            if st.st_size == self._pos:
                return
            # one line at a time, never whole: the log can be larger than the broker's memory limit
            for line in audit_mod.read_lines(self._path, self._pos, st.st_size):
                self._pos += len(line)              # a half-written last line is never yielded, so never consumed
                try:
                    self._fold(json.loads(line))
                except (ValueError, KeyError):
                    continue

    def _fold(self, rec):
        rid, ev = rec.get("id"), rec.get("event")
        if not rid or ev in ("approval_viewed",):
            return
        row = self._rows.get(rid)
        if row is None:
            if ev != "requested":
                return                              # started before the retained window
            row = self._rows[rid] = {
                "id": rid, "ts": rec["ts"], "time": rec["time"], "names": rec.get("names") or [],
                "mode": rec.get("mode"), "source": rec.get("source"), "outcome": "pending",
                "via": None, "approver": None, "risk": None, "summary": None, "summary_model": None, "summary_source": None, "summary_reason": None, "summary_rule": None, "late_rating": None, "error": None,
                "latency_ms": None, "grant_id": None, "rule_id": None, "rule_name": None, "decision_source": None, "plan_id": None, "plan_left_s": None, "delivered": False, "escalated": False,
                "method": rec.get("method"), "url": _short_url(rec.get("url")),
                "op": rec.get("op"), "item": rec.get("item"), "field": rec.get("field"),
                "key": rec.get("key"), "hosts": rec.get("hosts"), "hosts_added": rec.get("hosts_added"),
                "hosts_removed": rec.get("hosts_removed"), "final_seq": -1,
                "tls_mode": rec.get("tls_mode") if rec.get("tls_mode") in ("pin", "ca") else None,
                "pins_before": _pins(rec.get("pins_before")), "pins_after": _pins(rec.get("pins_after")),
                "ssh_what": rec.get("ssh_what"), "ssh_headline": rec.get("ssh_headline"), "peer": rec.get("peer"),
                "client_id": rec.get("client_id"), "client_name": rec.get("client_name"),
                "argv": _clean_argv(rec.get("argv")), "scripts": _scripts(rec),
                "exec_host": _clean(rec.get("host")) if rec.get("mode") == "exec" else None,
                "script_digest": _clean(rec.get("script_digest")) if rec.get("mode") == "exec" else None, "risk_reasons": None, "risk_model": None,
                "aliases_used": _aliases(rec.get("aliases_used")),
                "download": rec.get("download") is True,    # `asb http -o FILE`: a streamed download
            }
            self._events[rid] = []
            while len(self._rows) > self._max:
                self._events.pop(self._rows.popitem(last=False)[0], None)
        evs = self._events[rid]
        if len(evs) < _MAX_EVENTS:
            e = {"event": ev, "ts": rec.get("ts"), "time": rec.get("time")}
            for k in _EV_KEYS:
                if k in rec and (v := _clean(rec[k])) is not None:
                    e[k] = v
            evs.append(e)
        if ev == "assessed":
            row["risk_reasons"], row["risk_model"] = _clean(rec.get("reasons")), rec.get("model")
            row["summary_source"] = rec.get("summary_source")
            row["summary_reason"] = _word(rec.get("summary_reason"))
            row["summary_rule"] = _word(rec.get("summary_rule"))
        if ev == "description_updated":
            row["summary_source"] = rec.get("summary_source")
            row["summary_reason"] = _word(rec.get("summary_reason"))
            row["summary_rule"] = _word(rec.get("summary_rule"))
        if ev == "rated_late" and rec.get("late_level") in ("low", "medium", "high"):
            row["late_rating"] = rec["late_level"]
        if ev == "stored" and row["mode"] == "credential" and rec.get("names"):
            row["names"] = rec["names"]     # the human may have renamed it on the card
        if rec.get("risk"):
            row["risk"] = rec["risk"]
        if rec.get("summary"):
            row["summary"] = rec["summary"]
            if rec.get("summary_model"):
                row["summary_model"] = rec["summary_model"]
        if ev == "requested" and row["mode"] == "session":
            row["session_kind"] = rec.get("kind") if rec.get("kind") in ("ws", "http") else "http"
        if ev == "requested" and row["mode"] == "ws_message":     # the type only (a plain name); never the message
            mt = rec.get("message_type")
            row["message_type"] = mt if isinstance(mt, str) and sessionrules._WS_TYPE.fullmatch(mt) else None
        if ev == "exec_unreachable" and rec["seq"] > row["final_seq"]:
            # a remote command whose server could not be reached: before approval nobody was asked (the row is
            # hidden unless asked for); after approval the human's decision stands and the run's end is the error
            reason = rec.get("reason") if isinstance(rec.get("reason"), str) else "unknown"
            row["error"] = f"could not reach the server: {reason.replace('_', ' ')}"
            row["unreachable"] = True
            if rec.get("stage") == "before_approval":
                row["final_seq"], row["outcome"], row["never_asked"] = rec["seq"], "unreachable", True
                row["latency_ms"] = rec.get("latency_ms")
        if ev == "escalated":
            row["escalated"] = True
        elif ev == "delivered":
            row["delivered"] = True
        elif ev in _FINAL and rec["seq"] > row["final_seq"]:
            row["final_seq"] = rec["seq"]
            row["outcome"] = ev
            row["via"] = rec.get("via")
            row["approver"] = rec.get("approver")
            if rec.get("error") is not None or not row.get("unreachable"):
                row["error"] = rec.get("error")         # an after-approval unreachable note outlives "approved" (S11)
            row["latency_ms"] = rec.get("latency_ms")
            row["grant_id"] = rec.get("grant_id")
            row["rule_id"] = rec.get("rule_id")
            row["rule_name"] = rec.get("rule_name")
            row["decision_source"] = rec.get("decision_source")
            row["plan_id"] = rec.get("plan_id")
            row["plan_left_s"] = rec.get("plan_left_s")
            if ev == "approved" and row["via"] == "policy":
                row["outcome"] = "auto-approved"

    def detail(self, rid, pending_ids=()):
        """(row, events) for one request, or (None, None) when unknown. A request
        still open is returned with outcome "pending" for the caller to refuse."""
        if not valid_id(rid):
            return None, None
        self.refresh()
        with self._lock:
            row = self._rows.get(rid)
            if row is None:
                return None, None
            row, evs = dict(row), [dict(e) for e in self._events.get(rid, [])]
        if row["outcome"] == "pending" and rid not in pending_ids:
            row["outcome"] = "unknown"
        return row, evs

    def rows(self, pending_ids=(), outcome=None, secret=None, mode=None, q=None, unasked=False):
        """Newest first. `pending_ids` are requests the broker still holds open;
        a row with no final event that is not among them ended without a record. Requests answered before anyone
        was asked (a remote command whose server could not be reached) are left out unless `unasked` or the
        `unreachable` outcome is asked for: the list is what the human was asked about."""
        self.refresh()
        with self._lock:
            rows = [dict(r) for r in self._rows.values()]
        for r in rows:
            if r["outcome"] == "pending" and r["id"] not in pending_ids:
                r["outcome"] = "unknown"           # e.g. the broker restarted mid-request
        rows.reverse()
        if not unasked and outcome != "unreachable":
            rows = [r for r in rows if not r.get("never_asked")]
        if outcome:
            rows = [r for r in rows if r["outcome"] == outcome]
        if secret:
            rows = [r for r in rows if secret in r["names"]]
        if mode:
            rows = [r for r in rows if r["mode"] == mode]
        if q:
            q = q.lower()
            rows = [r for r in rows if q in " ".join(
                str(x) for x in (r["id"], ", ".join(r["names"]), r["method"], r["url"], r["source"],
                                 r["summary"], r["approver"], r["error"], r["ssh_what"], r["ssh_headline"], r["op"],
                                 r["mode"], r.get("client_name"), " ".join(r["argv"] or ()))
                if x).lower()]
        return rows

    def secrets_seen(self):
        with self._lock:
            return sorted({n for r in self._rows.values() for n in r["names"]})
