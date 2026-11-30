"""Streamed downloads (`asb http ... -o FILE`): the `downloads` config, the single-use ticket and the outcome record.

A download is approved like any http call (plain, session or plan). The release makes NO upstream call: it
issues a ticket (32 random bytes, urlsafe base64) tied to the request id and the client id. The client redeems
it once on `GET /v1/requests/{id}/body`, where the broker makes the upstream call and `relay` sends the body on.
After a broken transfer the client reads the outcome label once through `GET /v1/requests/{id}`.

Nothing here touches the broker's locks: `Tickets` has its own, and never calls back into the broker, so the
broker may call it while holding `_lock` (lock order: broker `_lock`, then `Tickets._lock`).
"""
import hashlib
import http.client
import json
import secrets
import socket
import threading
import time

DEFAULTS = {"max_bytes": 268435456, "ticket_ttl_s": 60}
MAX_BYTES_MIN, MAX_BYTES_MAX = 1_048_576, 4_294_967_296
TTL_MIN, TTL_MAX = 10, 600
GRACE_S = 300               # how long a recorded outcome waits to be read before its request may be dropped
RUNNING_CEILING_S = 6 * 3600    # a running download holds its request at most this long (a relay that never records)

# the closed set of outcome labels a finished (or aborted) download is recorded with
OUTCOMES = frozenset({"complete", "credential_in_response", "too_large", "upstream_error", "upstream_timeout",
                      "client_gone", "encoded_response", "revoked", "refused"})

CHUNK = 65536               # bytes read from the upstream (and at most written to the client) at a time
READ_TIMEOUT_S = 30         # per read from the upstream, and per write to the client; never the whole transfer
LIVENESS_S = 1.0            # how often a running relay asks whether its plan, session or client was revoked/closed
MAX_UPSTREAM_HEADERS_JSON = 32768   # bytes of X-Asb-Upstream-Headers JSON at most (the line stays well under 64 KiB)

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
        self._changed = threading.Condition(self._lock)    # an outcome recorded, or a ticket or download dropped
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

    def record(self, rid, outcome, bytes_, now, settled=True):
        """Record how the running download of `rid` ended (a label from OUTCOMES) and how many body bytes were
        sent. Does nothing unless `rid` is running (redeemed and not yet recorded).

        `settled=False` (the relay's `complete`, recorded before the terminating chunk) means the relay has not
        finished its own bookkeeping yet (a plan's in-flight slot, a session's registration); `settle` marks
        that. `outcome` reports it only once settled and `wait_outcome` waits for that, so a client that moves on
        after its answer never finds the slot still held."""
        if outcome not in OUTCOMES:
            raise ValueError("unknown download outcome")
        with self._lock:
            if self._running.pop(rid, None) is None:
                return
            self._outcomes[rid] = {"outcome": outcome, "bytes": int(bytes_), "at": now, "read": False,
                                   "settled": bool(settled)}
            self._changed.notify_all()

    def settle(self, rid):
        """The relay of `rid` has finished everything after its record (see `record`)."""
        with self._lock:
            o = self._outcomes.get(rid)
            if o is not None and not o["settled"]:
                o["settled"] = True
                self._changed.notify_all()

    def _pending(self, rid):
        o = self._outcomes.get(rid)
        if o is not None:
            return not o["settled"]
        return rid in self._issued or rid in self._running

    def wait_outcome(self, rid, timeout):
        """Wait up to `timeout` seconds while `rid` has a live ticket, a running download or an outcome not yet
        settled (the result poll's long-poll for `download_outcome`). Returns at once otherwise."""
        end = time.monotonic() + max(0.0, timeout)
        with self._changed:
            while self._pending(rid):
                left = end - time.monotonic()
                if left <= 0:
                    return
                self._changed.wait(left)

    def outcome(self, rid):
        """{"outcome", "bytes"} once the download of `rid` has been recorded and settled, else None (the client
        asks again): a `complete` is never handed out while the relay still holds a plan slot or registration."""
        with self._lock:
            o = self._outcomes.get(rid)
            return None if o is None or not o["settled"] else {"outcome": o["outcome"], "bytes": o["bytes"]}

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
            if late:
                self._changed.notify_all()
        self._abandon(specs)

    def forget(self, rid):
        """Drop everything about `rid` (its request is being dropped)."""
        with self._lock:
            old = self._issued.pop(rid, None)
            self._running.pop(rid, None)
            self._outcomes.pop(rid, None)
            self._changed.notify_all()
        self._abandon([old["spec"]] if old else [])


def content_length(msg):
    """The upstream's Content-Length as an int, or None (absent, or not one plain number)."""
    vals = msg.get_all("Content-Length") or []
    if len(set(v.strip() for v in vals)) != 1:
        return None
    v = vals[0].strip()
    return int(v) if v.isascii() and v.isdigit() else None


def headers_json(masked_headers):
    """The X-Asb-Upstream-Headers value: compact ASCII JSON of `masked_headers`, at most MAX_UPSTREAM_HEADERS_JSON
    bytes. When the whole object is larger it is {"_truncated": true} plus as many whole entries (in order) as
    fit."""
    whole = json.dumps(masked_headers, ensure_ascii=True, separators=(",", ":"))
    if len(whole) <= MAX_UPSTREAM_HEADERS_JSON:
        return whole
    parts = ['"_truncated":true']
    size = len(parts[0]) + 2                # the braces
    for k, v in masked_headers.items():
        ent = json.dumps(k, ensure_ascii=True) + ":" + json.dumps(v, ensure_ascii=True)
        if size + 1 + len(ent) > MAX_UPSTREAM_HEADERS_JSON:
            continue
        parts.append(ent)
        size += 1 + len(ent)
    return "{" + ",".join(parts) + "}"


def _json_error(handler, code, obj):
    raw = json.dumps(obj).encode()
    handler.close_connection = True
    handler.send_response(code)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(raw)))
    handler.send_header("Connection", "close")
    handler.end_headers()
    handler.wfile.write(raw)


def relay(handler, upstream_response, scanner, max_bytes, masked_headers, status, alive=None, on_complete=None,
          session_info=None):
    """Send the upstream body to the client of `handler` (a BaseHTTPRequestHandler on an HTTP/1.0 server) as one
    HTTP/1.1 chunked response, through `scanner` (a masking.StreamScanner). Returns (outcome, bytes sent).

    A Content-Length over `max_bytes` answers 413 {"error": "too_large"} before any body. Otherwise the answer
    is 200 with `X-Asb-Upstream-Status` and `X-Asb-Upstream-Headers` (JSON of `masked_headers`, which carry no
    Set-Cookie), then CHUNK-sized chunks. Only a complete body ends with the terminating chunk; on any other
    outcome the connection is closed without it, so the client sees an incomplete body, never a clean end. A
    206 or a Content-Range is a cut body: a form begun at its end counts (`scanner.finish(cut=True)`). Never
    raises for a socket failure on either side; holds no lock.

    `alive()`, when given, is asked between chunks at most every LIVENESS_S seconds; False (the plan, session or
    client was revoked or closed) stops the relay with outcome `revoked`. A deadline passing does not stop it.

    `session_info`, for a session download, is sent as `X-Asb-Session` (compact ASCII JSON): the capture names
    captured and missing, calls left and seconds left, as an in-memory session call reports them (never a value).

    `on_complete(bytes_sent)`, when given, is called once every data byte has been written and the scanner has
    finished, BEFORE the terminating chunk: the client trusts a clean end only when the broker already says
    `complete` with that exact count. From then on the outcome is `complete` even if the terminator cannot be
    written (every data byte has gone out; the terminator only signals the end)."""
    msg = upstream_response.headers
    handler.close_connection = True
    cl = content_length(msg)
    # http.client sets length to 0 when no body can follow (HEAD, 204, 304, 1xx), whatever Content-Length says
    no_body = getattr(upstream_response, "length", None) == 0
    if cl is not None and cl > max_bytes and not no_body:
        try:
            _json_error(handler, 413, {"error": "too_large"})
        except OSError:
            pass
        return "too_large", 0
    cut = int(status) == 206 or any(k.lower() == "content-range" for k in msg.keys())
    try:
        handler.connection.settimeout(READ_TIMEOUT_S)       # a client that stops reading is a client gone
    except (OSError, AttributeError):
        pass
    head = ("HTTP/1.1 200 OK\r\n"
            "Content-Type: application/octet-stream\r\n"
            "Transfer-Encoding: chunked\r\n"
            "Cache-Control: no-store\r\n"
            "Connection: close\r\n"
            f"X-Asb-Upstream-Status: {int(status)}\r\n"
            "X-Asb-Upstream-Headers: " + headers_json(masked_headers) + "\r\n"
            + ("X-Asb-Session: " + json.dumps(session_info, ensure_ascii=True, separators=(",", ":")) + "\r\n"
               if session_info is not None else "")
            + "\r\n")
    wfile = handler.wfile
    sent = 0

    def chunk(data):
        wfile.write(b"%x\r\n" % len(data) + data + b"\r\n")

    try:
        wfile.write(head.encode("ascii"))
    except OSError:
        return "client_gone", 0
    read = getattr(upstream_response, "read1", None) or upstream_response.read
    declared = getattr(upstream_response, "length", None)      # http.client's: 0 for HEAD/204/304, None if unknown
    declared = declared if isinstance(declared, int) and not isinstance(declared, bool) else None
    total = 0
    checked = time.monotonic()

    def stopped(t_read):
        """Ask `alive` when LIVENESS_S passed since the last ask, or always when the read that just returned
        blocked longer than that (a revoke during the read must not let its bytes out)."""
        nonlocal checked
        now = time.monotonic()
        if alive is None or (now - checked < LIVENESS_S and now - t_read <= LIVENESS_S):
            return False
        checked = now
        return not alive()

    while True:
        if stopped(time.monotonic()):
            return "revoked", sent
        t_read = time.monotonic()
        try:
            data = read(min(CHUNK, max_bytes + 1 - total))
        except (socket.timeout, TimeoutError):
            return "upstream_timeout", sent
        except (OSError, http.client.HTTPException, ValueError):
            return "upstream_error", sent
        if not data:
            if stopped(t_read):
                return "revoked", sent
            break
        total += len(data)
        if total > max_bytes:
            return "too_large", sent
        out = scanner.feed(data)
        if out is None:
            return "credential_in_response", sent
        if stopped(t_read):                 # after the read and before any of its bytes are written
            return "revoked", sent
        if out:
            try:
                chunk(out)
            except OSError:
                return "client_gone", sent
            sent += len(out)
    if declared is not None and total < declared:
        return "upstream_error", sent       # the upstream closed before the length it declared
    tail = scanner.finish(cut)
    if tail is None:
        return "credential_in_response", sent
    try:
        if tail:
            chunk(tail)
            sent += len(tail)
        wfile.flush()
    except OSError:
        return "client_gone", sent
    if on_complete is not None:
        on_complete(sent)
    try:
        wfile.write(b"0\r\n\r\n")
        wfile.flush()
    except OSError:
        if on_complete is None:
            return "client_gone", sent
    return "complete", sent
