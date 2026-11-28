"""Streamed downloads (`asb http ... -o FILE`): the `downloads` config, the single-use ticket and the outcome record.

A download is approved like any http call (plain, session or plan). The release makes NO upstream call: it
issues a ticket (32 random bytes, urlsafe base64) tied to the request id and the client id. The client redeems
it once on `GET /v1/requests/{id}/body`, where the broker makes the upstream call and relays the body (the relay
is not in this module yet). After a broken transfer the client reads the outcome label once through
`GET /v1/requests/{id}`.

Nothing here touches the broker's locks: `Tickets` has its own, and never calls back into the broker, so the
broker may call it while holding `_lock` (lock order: broker `_lock`, then `Tickets._lock`).
"""
import hashlib
import secrets
import threading

DEFAULTS = {"max_bytes": 268435456, "ticket_ttl_s": 60}
MAX_BYTES_MIN, MAX_BYTES_MAX = 1_048_576, 4_294_967_296
TTL_MIN, TTL_MAX = 10, 600
GRACE_S = 300               # how long a recorded outcome waits to be read before its request may be dropped
RUNNING_CEILING_S = 6 * 3600    # a running download holds its request at most this long (a relay that never records)

# the closed set of outcome labels a finished (or aborted) download is recorded with
OUTCOMES = frozenset({"complete", "credential_in_response", "too_large", "upstream_error", "upstream_timeout",
                      "client_gone", "encoded_response"})

# what the approval card, the notification and the history say about a download (a fixed string)
MARK = "download (streamed to a file)"


def _int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def parse_config(raw, field="downloads"):
    """Validate `downloads` -> {"max_bytes", "ticket_ttl_s"}. None means the defaults. Raises ValueError naming
    the field."""
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError(f"{field} must be an object")
    for k in raw:
        if k not in DEFAULTS:
            raise ValueError(f"{field}.{k} is not a known option")
    out = {**DEFAULTS, **raw}
    if not _int(out["max_bytes"]) or not MAX_BYTES_MIN <= out["max_bytes"] <= MAX_BYTES_MAX:
        raise ValueError(f"{field}.max_bytes must be a whole number of bytes from {MAX_BYTES_MIN} to {MAX_BYTES_MAX}")
    if not _int(out["ticket_ttl_s"]) or not TTL_MIN <= out["ticket_ttl_s"] <= TTL_MAX:
        raise ValueError(f"{field}.ticket_ttl_s must be a whole number of seconds from {TTL_MIN} to {TTL_MAX}")
    return out


def _digest(ticket):
    return hashlib.sha256(ticket.encode("utf-8", "replace")).digest()


class Tickets:
    """Download tickets and outcomes, by request id. Thread-safe (its own lock).

    Per request id, at most one of:
      * an issued ticket, not yet redeemed (`issue`), live until `ticket_ttl_s` after issue;
      * a running download (`redeem` succeeded, `record` not yet called), held at most RUNNING_CEILING_S;
      * a recorded outcome (`record`), kept until `forget`.

    `on_abandon(spec)` is called (outside this lock) with the stored spec of every ticket dropped without being
    redeemed: late, swept, forgotten or replaced. The broker uses it to give a plan's reserved use back.
    """

    def __init__(self, ttl_s=DEFAULTS["ticket_ttl_s"], on_abandon=None):
        self.ttl_s = ttl_s
        self._on_abandon = on_abandon
        self._lock = threading.Lock()
        self._issued = {}           # rid -> {"client", "digest", "spec", "expires"}
        self._running = {}          # rid -> time redeemed (not yet recorded)
        self._outcomes = {}         # rid -> {"outcome", "bytes", "at", "read"}

    def _abandon(self, specs):
        for spec in specs:
            if self._on_abandon is not None:
                try:
                    self._on_abandon(spec)
                except Exception:  # noqa: BLE001 -- dropping a ticket must never fail its caller
                    pass

    def issue(self, rid, client_id, spec, now):
        """A new single-use ticket for request `rid` of client `client_id`; returns it. Only its sha256 is kept.

        `spec` is what the relay (Task 7) needs to make the upstream call; `redeem` hands it back once. Its keys:

          * "kind": "http" | "session" | "plan"
          * "names": [credential names] (the request's, in order)
          * "spec": the request spec. kind "http": the plain http spec as `_do_http` takes it (method, url,
            headers, body, body_b64, download). kind "session": the full session call as `sessions.run_http`
            takes it (method, url, headers, body, body_b64, capture_expr; no `json:` capture). kind "plan": the
            request spec as the agent sent it (the plan id already removed).
          * kind "session" only: "session": the agent's session id (look it up with `_sess_lookup(sid, cid, now)`;
            `Broker.download_session` does that and re-checks the session is alive). The call was ALREADY charged
            against the session's max_calls when the ticket was issued; the relay must not charge it again.
          * kind "plan" only: "frozen": the `plans.Frozen` request that matched, and "match": the `plans.Match`
            (plan_id, rule_index, rule, client_id). The use is consumed and the match STILL HOLDS its in-flight
            slot (handed off from the request thread, `Match.hand_off`): the plan's max_inflight counts the
            download until the relay calls `match.release()` in its `finally` (and `match.refund()` first when
            nothing was sent). An unredeemed ticket that is dropped is refunded and released by `on_abandon`.
            The relay re-checks `plans.time_left(match.plan_id)`, substitutes with `plans.substitute(frozen, env,
            match.rule, plans_cfg, live_vars)` and sends that object exactly (`plans.assert_sent_is_matched`).
        """
        ticket = secrets.token_urlsafe(32)
        with self._lock:
            self._outcomes.pop(rid, None)
            self._running.pop(rid, None)
            old = self._issued.pop(rid, None)
            self._issued[rid] = {"client": client_id, "digest": _digest(ticket), "spec": spec,
                                 "expires": now + self.ttl_s}
        self._abandon([old["spec"]] if old else [])
        return ticket

    def redeem(self, rid, client_id, ticket, now):
        """The stored spec, once, when `ticket` is the live ticket of `rid` and `client_id` is its client; else
        None (wrong, late, reused, another client's). A late ticket is dropped; a wrong one is not (a guess
        from another client must not cancel the owner's download)."""
        if not isinstance(ticket, str) or not isinstance(rid, str):
            return None
        late = []
        try:
            with self._lock:
                ent = self._issued.get(rid)
                if ent is None:
                    return None
                if now >= ent["expires"]:
                    late.append(self._issued.pop(rid)["spec"])
                    return None
                ok = secrets.compare_digest(_digest(ticket), ent["digest"])
                if not ok or not secrets.compare_digest(str(client_id).encode(), str(ent["client"]).encode()):
                    return None
                self._issued.pop(rid, None)
                self._running[rid] = now
                return ent["spec"]
        finally:
            self._abandon(late)

    def record(self, rid, outcome, bytes_, now):
        """Record how the running download of `rid` ended (a label from OUTCOMES) and how many body bytes were
        sent. Does nothing unless `rid` is running (redeemed and not yet recorded)."""
        if outcome not in OUTCOMES:
            raise ValueError("unknown download outcome")
        with self._lock:
            if self._running.pop(rid, None) is None:
                return
            self._outcomes[rid] = {"outcome": outcome, "bytes": int(bytes_), "at": now, "read": False}

    def outcome(self, rid):
        """{"outcome", "bytes"} once the download of `rid` has been recorded, else None."""
        with self._lock:
            o = self._outcomes.get(rid)
            return None if o is None else {"outcome": o["outcome"], "bytes": o["bytes"]}

    def mark_read(self, rid):
        """The client has read the recorded outcome: its request no longer needs to be held for it."""
        with self._lock:
            o = self._outcomes.get(rid)
            if o is not None:
                o["read"] = True

    def holds(self, rid, now):
        """True while request `rid` must stay: its ticket is live, its download is running (for at most
        RUNNING_CEILING_S after redeem), or its outcome was recorded less than GRACE_S ago and has not been read."""
        with self._lock:
            ent = self._issued.get(rid)
            if ent is not None and now < ent["expires"]:
                return True
            started = self._running.get(rid)
            if started is not None and now < started + RUNNING_CEILING_S:
                return True
            o = self._outcomes.get(rid)
            return o is not None and not o["read"] and now < o["at"] + GRACE_S

    def sweep(self, now):
        """Drop every issued ticket past its expiry (abandoned: `on_abandon` gives a plan use back)."""
        with self._lock:
            late = [rid for rid, ent in self._issued.items() if now >= ent["expires"]]
            specs = [self._issued.pop(rid)["spec"] for rid in late]
        self._abandon(specs)

    def forget(self, rid):
        """Drop everything about `rid` (its request is being dropped)."""
        with self._lock:
            old = self._issued.pop(rid, None)
            self._running.pop(rid, None)
            self._outcomes.pop(rid, None)
        self._abandon([old["spec"]] if old else [])
