"""Read-only admin views for agents (docs/proposals/agent-read-only-admin.md): GET /v1/admin[/<view>].

What these pin:
  * the gates, in order: auth, the limiter (every authenticated admin call), the method (GET only, a write's body
    is never read), the role (the Clients-tab switch, memory only), then the view and its query;
  * every view is an allowlist: a field the broker did not mean to show never reaches the agent, and nothing about
    approval policy, risk, grants, rules, notifications or decisions is in any view;
  * view 4 counts only validation rejections whose text is in admin_api.VALIDATION, and every entry of that table
    is raised somewhere real in the broker (so a reworded message cannot silently stop being counted);
  * the switch itself: CSRF, the allowed durations, off on disable/revoke/remove/restart, expiry logged once.
"""
import json
import os
import re
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import _fast  # noqa: E402
import test_clients as tc  # noqa: E402
from secret_broker import admin_api  # noqa: E402
from secret_broker import audit_api  # noqa: E402
from secret_broker import clock as clock_mod  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..")


class Mono:
    """A monotonic clock the test moves (installed through secret_broker.clock)."""

    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class ABase(tc.CBase):
    def setUp(self):
        super().setUp()
        self.mono = Mono()
        clock_mod.install(mono=self.mono)
        self.addCleanup(clock_mod.install)
        _fast.wait_until(lambda: self.broker.admin_rollup.available, what="rollup backfill")

    def admin(self, path="", key=None, method="GET", body=None, headers=None):
        h = {"X-Client-Key": self.agent_key if key is None else key, **(headers or {})}
        code, text, hdr = self.raw(method, admin_api.PREFIX + path, body, h)
        return code, text, hdr

    def jadmin(self, path="", **kw):
        code, text, hdr = self.admin(path, **kw)
        return code, json.loads(text), hdr

    def turn_on(self, cid=None, hours="8"):
        return self.post("/clients/admin_read", {"id": cid or self.agent_id, "hours": hours})


# ---------------------------------------------------------------------------------------------- the gates
class Gates(ABase):
    def test_no_key_is_401_and_not_logged_as_an_admin_read(self):
        code, _, _ = self.raw("GET", "/v1/admin/clients")
        self.assertEqual(code, 401)
        code, _, _ = self.admin("/clients", key="asbc1_nope")
        self.assertEqual(code, 401)
        self.assertEqual(self.events("admin_read"), [])

    def test_index_says_off_then_on(self):
        code, body, hdr = self.jadmin()
        self.assertEqual(code, 200)
        self.assertEqual(body["enabled"], False)
        self.assertEqual(body["views"], list(admin_api.VIEW_NAMES))
        self.assertEqual(hdr["Cache-Control"], "no-store")
        self.turn_on()
        self.assertTrue(self.jadmin()[1]["enabled"])

    def test_index_rejects_a_query_whatever_the_role(self):
        self.assertEqual(self.admin("?x=1")[0], 400)
        self.turn_on()
        self.assertEqual(self.admin("?x=1")[0], 400)

    def test_views_are_403_while_off(self):
        for v in admin_api.VIEW_NAMES:
            code, body, _ = self.jadmin("/" + v)
            self.assertEqual(code, 403, v)
            self.assertEqual(body["code"], "admin_off")
        self.assertTrue(self.events("admin_read_refused"))

    def test_the_role_is_checked_before_the_view_name(self):
        # an agent without the role cannot probe which views or credentials exist
        self.assertEqual(self.admin("/nosuch")[0], 403)
        self.assertEqual(self.admin("/credentials?name=svc")[0], 403)
        self.turn_on()
        self.assertEqual(self.admin("/nosuch")[0], 404)
        code, body, _ = self.jadmin("/index")           # the index is only the bare prefix
        self.assertEqual(code, 404)
        self.assertEqual(body["code"], "admin_view")
        self.assertEqual(self.admin("/")[0], 404)

    def test_writes_are_405(self):
        self.turn_on()
        for m in ("POST", "PUT", "DELETE", "PATCH"):
            code, text, hdr = self.admin("/clients", method=m, body={"x": 1})
            self.assertEqual(code, 405, m)
            self.assertEqual(json.loads(text)["code"], "admin_method")

    def test_a_write_body_is_never_read(self):
        # a POST that promises a body it never sends is answered at once, and the connection is closed
        import socket
        self.turn_on()
        s = socket.create_connection(("127.0.0.1", self.c.server_address[1]), timeout=5)
        self.addCleanup(s.close)
        s.sendall(b"POST /v1/admin/clients HTTP/1.1\r\nHost: x\r\nX-Client-Key: " + self.agent_key.encode()
                  + b"\r\nContent-Length: 100000\r\n\r\n")
        data = b""
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break                               # closed by the server without waiting for the body
            data += chunk
        self.assertTrue(data.startswith(b"HTTP/1.") and b" 405 " in data.split(b"\r\n")[0], data[:80])

    def test_a_write_without_a_key_is_401(self):
        code, _, _ = self.raw("POST", "/v1/admin/clients", {"x": 1})
        self.assertEqual(code, 401)

    def test_limiter_counts_every_authenticated_admin_call(self):
        # role off, so every call is refused: they still count
        n, _ = admin_api.RATE_LIMIT
        for _ in range(n):
            self.assertIn(self.admin("/clients")[0], (403,))
        code, body, hdr = self.jadmin()
        self.assertEqual(code, 429)
        self.assertEqual(body["code"], "admin_rate")
        self.assertEqual(hdr["Retry-After"], "60")
        self.turn_on()
        self.assertEqual(self.admin("/clients")[0], 429)       # the role does not lift the limit
        # another client has its own budget
        other = self.new_client("other")
        self.assertEqual(self.admin(key=other["secret"])[0], 200)

    def test_limiter_window_passes(self):
        lim = admin_api.Limiter((2, 10), clock=self.mono)
        self.assertTrue(lim.hit("a"))
        self.assertTrue(lim.hit("a"))
        self.assertFalse(lim.hit("a"))
        self.mono.t += 10
        self.assertTrue(lim.hit("a"))

    def test_query_validation(self):
        self.turn_on()
        for q in ("/clients?x=1", "/broker?days=1", "/failures?days=0", "/failures?days=31", "/failures?days=1e1",
                  "/failures?days=7&days=7", "/failures?days", "/failures?days=%37"):
            self.assertEqual(self.admin(q)[0], 400, q)
        self.assertEqual(self.admin("/failures?days=30")[0], 200)
        self.assertEqual(self.admin("/credentials?name=no/such")[0], 404)
        self.assertEqual(self.admin("/credentials?name=nosuch")[0], 404)

    def test_other_status_responses_are_no_store_too(self):
        code, _, hdr = self.raw("GET", "/v1/status", headers={"X-Client-Key": self.agent_key})
        self.assertEqual(code, 200)
        self.assertEqual(hdr["Cache-Control"], "no-store")

    def test_reads_and_refusals_are_audited_and_visible_to_the_caller(self):
        self.admin("/clients")
        self.turn_on()
        self.admin("/clients")
        self.admin("/credentials?name=svc")
        reads = self.events("admin_read")
        self.assertEqual([r["view"] for r in reads], ["clients", "credentials"])
        self.assertEqual(reads[1]["name"], "svc")
        self.assertEqual(reads[0]["client_id"], self.agent_id)
        self.assertEqual(self.events("admin_read_refused")[0]["reason"], "off")
        self.assertEqual(self.events("client_admin_read_set")[0]["hours"], 8)
        # the caller sees its own admin_read records through /v1/audit, with view/rows/reason only; the
        # human's switch stays hidden, and another client's reads are not returned
        other = self.new_client("other")
        self.turn_on(other["id"])
        self.admin("/broker", key=other["secret"])
        self.mono.t += 8 * 3600
        self.broker.sweep_admin_read()
        code, text = self.api("GET", "/v1/audit")
        self.assertEqual(code, 200, text)
        evs = json.loads(text)["events"]
        mine = [e for e in evs if e["event"] == "admin_read"]
        self.assertEqual(sorted(e.get("view") for e in mine), ["clients", "credentials"])
        for e in mine:
            for k in ("name", "peer", "truncated", "client_name"):
                self.assertNotIn(k, e)
        self.assertEqual([e.get("reason") for e in evs if e["event"] == "admin_read_refused"], ["off"])
        for hidden in ("client_admin_read_set", "client_admin_read_expired"):
            self.assertTrue(self.events(hidden), hidden)
            self.assertNotIn(hidden, text)
        self.assertNotIn('"broker"', text)


# ---------------------------------------------------------------------------------------------- the views
LEAKS = ("auto_approve", "timed_grant", "grant", "risk", "yolo", "guidance", "rule", "presence", "pending",
         "approved", "denied", "expired", "notification", "deliver", "secret_hash")


class Views(ABase):
    def setUp(self):
        super().setUp()
        self.turn_on()

    def assert_no_leaks(self, text):
        low = text.lower()
        for w in LEAKS:
            self.assertNotIn(w, low, w)

    def test_clients_view(self):
        other = self.new_client("laptop2", claim="bob@laptop2")
        code, body, _ = self.jadmin("/clients")
        self.assertEqual(code, 200)
        rows = {r["name"]: r for r in body["clients"]}
        self.assertEqual(set(rows["test-agent"]), set(admin_api.CLIENT_ROW))
        self.assertTrue(rows["test-agent"]["self"])
        self.assertFalse(rows["laptop2"]["self"])
        self.assertEqual(rows["laptop2"]["claim_unverified"], "bob@laptop2")
        self.assertRegex(rows["laptop2"]["created"], r"\A\d{4}-\d\d-\d\d\Z")
        # the exact last address (Ryan's answer 2), last seen to the hour
        self.as_client(other["secret"], "GET", "/v1/status")
        self.broker.clients.flush_due()
        rows = {r["name"]: r for r in self.jadmin("/clients")[1]["clients"]}
        self.assertEqual(rows["laptop2"]["last_source"], "127.0.0.1")
        self.assertEqual((rows["laptop2"]["kind"], rows["test-agent"]["kind"]), ("", ""))   # no version reported
        self.assertRegex(rows["laptop2"]["last_seen"] or "", r"\A\d{4}-\d\d-\d\dT\d\d:00:00Z\Z")
        self.assert_no_leaks(json.dumps(body))
        self.assertNotIn(other["hash"], json.dumps(body))

    def test_a_sudo_helpers_client_is_labelled_and_never_outdated(self):
        helper = self.new_client("box_sudo-access")
        self.raw("GET", "/v1/status", headers={"X-Client-Key": helper["secret"], "User-Agent": "asb/1.2 (+x)"})
        row = {r["name"]: r for r in self.jadmin("/clients")[1]["clients"]}["box_sudo-access"]
        self.assertEqual((row["version"], row["kind"], row["outdated"]), ("1.2", "asb", True))     # premise
        self.raw("GET", "/v1/status", headers={"X-Client-Key": helper["secret"], "User-Agent": "asb-root-exec/0.1.0 (+x)"})
        body = self.jadmin("/clients")[1]
        row = {r["name"]: r for r in body["clients"]}["box_sudo-access"]
        self.assertEqual((row["version"], row["kind"], row["outdated"]), ("0.1.0", "sudo_helper", None))
        self.assertEqual(set(row), set(admin_api.CLIENT_ROW))

    def test_a_record_from_before_client_kind_is_an_asb_client(self):
        other = self.new_client("old-box")
        self.raw("GET", "/v1/status", headers={"X-Client-Key": other["secret"], "User-Agent": "asb/1.2 (+x)"})
        with self.broker.clients._lock:
            del self.broker.clients._clients[other["id"]]["client_kind"]     # as loaded from an older clients.json
        row = {r["name"]: r for r in self.jadmin("/clients")[1]["clients"]}["old-box"]
        self.assertEqual((row["version"], row["kind"], row["outdated"]), ("1.2", "asb", True))
        self.assertIn("aria-label='Upgrade recommended", self.get("/clients")[1])

    def test_broker_view(self):
        code, body, _ = self.jadmin("/broker")
        self.assertEqual(code, 200)
        self.assertEqual(set(body) - {"view", "generated_at"}, set(admin_api.VIEWS["broker"]))
        self.assertEqual(set(body["features"]), set(admin_api.FEATURES))
        self.assertTrue(all(isinstance(v, bool) for v in body["features"].values()))
        self.assertIsInstance(body["uptime_s"], int)
        self.assertEqual(body["backend_type"], self.broker.status()["backend"]["type"])
        self.assert_no_leaks(json.dumps({k: v for k, v in body.items() if k != "features"}))

    def test_credentials_view(self):
        code, body, _ = self.jadmin("/credentials")
        self.assertEqual(code, 200)
        rows = {r["name"]: r for r in body["credentials"]}
        self.assertEqual(rows["svc"]["vars"], ["SVC_TOKEN"])
        self.assertEqual(rows["svc"]["allowed_hosts"], ["127.0.0.1"])
        self.assertEqual(rows["svc"]["kind"], "http")
        self.assertEqual(rows["deploy"]["kind"], "ssh")
        self.assertEqual(rows["deploy"]["vars"], [])
        self.assertRegex(rows["deploy"]["ssh_fingerprint"], r"\ASHA256:")
        self.assertNotIn(tc.t.SECRET, json.dumps(body))
        self.assertNotIn("other-secret", json.dumps(body))
        one = self.jadmin("/credentials?name=svc")[1]["credentials"]
        self.assertEqual([r["name"] for r in one], ["svc"])

    def test_tls_pins_are_written_as_everywhere_else(self):
        secrets_ = dict(self.broker.cfg["secrets"])
        secrets_["svc"] = dict(secrets_["svc"], _tls={"fingerprint": ("ab" * 32,)})
        self.broker.cfg["secrets"] = secrets_
        row = self.jadmin("/credentials?name=svc")[1]["credentials"][0]
        self.assertEqual(row["tls_pins"], ["sha256:" + "ab" * 32])

    def test_internal_secrets_are_not_listed(self):
        self.broker._internal_secrets = lambda: (frozenset({"other"}),) + tuple(
            type(self.broker)._internal_secrets(self.broker)[1:])
        names = [r["name"] for r in self.jadmin("/credentials")[1]["credentials"]]
        self.assertNotIn("other", names)
        self.assertEqual(self.admin("/credentials?name=other")[0], 404)

    def test_project_drops_fields_it_does_not_list(self):
        snap = {"clients": [{"name": "a", "state": "active", "secret_hash": "x", "rules": ["r"]}], "grants": [1]}
        out = admin_api.project("clients", snap)
        self.assertEqual(set(out), {"view", "generated_at", "threshold", "clients"})
        self.assertEqual(set(out["clients"][0]), set(admin_api.CLIENT_ROW))
        self.assertEqual(admin_api.project("broker", {"features": {"ssh": {"enabled": True}, "yolo": True}})
                         ["features"].get("yolo"), None)

    def test_values_are_cleaned(self):
        out = admin_api.project("clients", {"clients": [{"name": "a\x1b[31m", "state": 3, "self": "yes"}]})
        row = out["clients"][0]
        self.assertEqual(row["name"], "")
        self.assertEqual(row["state"], "")
        self.assertIs(row["self"], False)

    def test_views_do_not_move_with_approval_policy(self):
        """Approval decisions and policy changes are invisible: each view reads the same before and after."""
        def snap():
            out = {}
            for v in ("clients", "broker", "credentials", "failures"):
                b = self.jadmin("/" + v)[1]
                b.pop("generated_at")
                if v == "broker":
                    b.pop("uptime_s")
                out[v] = b
            return out
        # Events are counted at the real time; each snapshot reads one day later, so today counts as completed
        # and anything the requests, decisions or the policy change below fed into view 4 would show.
        shift = [86400]
        self.broker.admin_rollup.clock = lambda: time.time() + shift[0]
        before = snap()
        shift[0] = 0
        rid = self.http()                           # a real request, then a denial
        self.decide(rid, "deny")
        self.assertTrue(self.events("denied"))
        self.broker._auto_max = "high"              # a policy change (what risk.auto_approve_max sets)
        code, text = self.api("POST", "/v1/requests", {   # refused by the denial cooldown (policy): not counted
            "mode": "http", "names": ["svc"], "method": "GET", "url": "http://127.0.0.1/x", "headers": {}})
        self.assertEqual(code, 403, text)
        rid = self.http(names=("other",))
        self.assertEqual(self.decide(rid, "approve")[0], 303)
        self.assertEqual(self.result(rid).get("status"), "approved")
        shift[0] = 86400
        self.assertEqual(snap(), before)
        # positive control: a validation rejection made the same way does show
        shift[0] = 0
        self.api("POST", "/v1/requests", {"mode": "http", "names": ["svc"], "method": "GET", "url": "ftp://x",
                                          "headers": {}})
        shift[0] = 86400
        self.assertEqual(snap()["failures"]["by_client"][0]["classes"], {"bad_url": 1})

    def test_encode_drops_whole_oldest_days(self):
        days = ["2026-01-%02d" % d for d in range(1, 11)]
        rows = [{"day": d, "client": "c%05d" % i, "classes": {"bad_url": 1}} for d in days for i in range(1000)]
        auth = [{"day": d, "client_auth_failed": 1, "client_disabled_denied": 0} for d in days]
        raw, body = admin_api.encode({"view": "failures", "by_client": rows, "by_credential": [], "auth": auth})
        self.assertLessEqual(len(raw), admin_api.BODY_CAP)
        sent = json.loads(raw)
        self.assertEqual(sent, body)
        self.assertTrue(sent["truncated"])
        kept = sorted({r["day"] for r in sent["by_client"]})
        self.assertEqual(kept, days[-len(kept):])                   # the newest days, each one whole
        self.assertTrue(all(sum(r["day"] == d for r in sent["by_client"]) == 1000 for d in kept))
        self.assertEqual([r["day"] for r in sent["auth"]], kept)    # the series stay aligned
        small = {"view": "failures", "by_client": [], "by_credential": [], "auth": []}
        self.assertNotIn("truncated", admin_api.encode(small)[1])

    def test_a_non_series_view_too_large_is_refused_not_cut(self):
        big = {"view": "clients", "clients": [{"name": "x" * 200}] * 5000}
        with self.assertRaises(admin_api.Refused) as cm:
            admin_api.encode(big)
        self.assertEqual(cm.exception.status, 500)


# ---------------------------------------------------------------------------------------------- view 4
class Failures(ABase):
    def test_validation_table_is_pinned_to_real_raise_sites(self):
        src = ""
        for dp, _, fs in os.walk(os.path.join(ROOT, "secret_broker")):
            for f in fs:
                if f.endswith(".py") and f != "admin_api.py":
                    with open(os.path.join(dp, f)) as fh:
                        src += fh.read()
        samples = {
            "unknown_credential": ["unknown secret name",
                                   "unknown secret name, but the credential backend is not healthy"],
            "bad_url": ["bad url"],
            "host_not_allowed": ["host example.com is not allowed for svc", "that port is not allowed for this host"],
            "bad_body": ["body_b64 is not valid base64", "send body or body_b64, not both"],
            "unknown_var": ["placeholder {{X}} not provided by requested secrets"],
            "var_conflict": ["a and b both define X; request them separately"],
            "wrong_kind": ["an ssh key can only be used to sign (asb ssh-agent)"],
        }
        self.assertEqual(set(samples), admin_api.CLASSES)
        for cls, texts in samples.items():
            for t in texts:
                self.assertEqual(admin_api.classify(t), cls, t)
        for needle in ("unknown secret name", '"bad url"', "is not allowed for ", "that port is not allowed for this host",
                       "body_b64 is not valid base64", "send body or body_b64, not both",
                       "not provided by requested secrets", "request them separately",
                       "an ssh key can only be used to sign"):
            self.assertIn(needle, src, needle)
        for t in ("denied recently; wait", "too many pending requests", "a plan covers this", None, 7, ""):
            self.assertIsNone(admin_api.classify(t), t)

    def test_feed_counts_only_validation_in_the_listed_modes(self):
        r = admin_api.Rollup(clock=lambda: 86400 * 10 + 5)
        r.available = True
        rec = {"mode": "http", "reason": "bad url", "client_name": "a", "names": ["svc"]}
        r.feed("rejected", rec, ts=86400 * 9)
        r.feed("rejected", {**rec, "mode": "exec"}, ts=86400 * 9)
        r.feed("rejected", {**rec, "mode": "sudo"}, ts=86400 * 9)
        r.feed("rejected", {**rec, "mode": "plan"}, ts=86400 * 9)
        r.feed("rejected", {**rec, "mode": "ssh_sign"}, ts=86400 * 9)
        r.feed("rejected", {**rec, "reason": "denied recently"}, ts=86400 * 9)
        r.feed("bad_request", {"reason": "bad url", "client_name": "a"}, ts=86400 * 9)
        r.feed("client_auth_failed", {"suppressed": 4}, ts=86400 * 9)
        r.feed("client_disabled_denied", {}, ts=86400 * 9)
        r.feed("rejected", rec, ts=86400 * 10)              # today: not shown
        s = r.snapshot(7, frozenset({"svc"}))
        self.assertEqual(s["through"], "1970-01-10")
        self.assertEqual(s["by_client"], [{"day": "1970-01-10", "client": "a", "classes": {"bad_url": 1}}])
        self.assertEqual(s["by_credential"], [{"day": "1970-01-10", "credential": "svc", "classes": {"bad_url": 1}}])
        self.assertEqual(s["auth"], [{"day": "1970-01-10", "client_auth_failed": 5, "client_disabled_denied": 1}])
        # a credential no longer in the live catalog (or internal) is dropped at read time
        self.assertEqual(r.snapshot(7, frozenset())["by_credential"], [])

    def test_names_per_day_are_bounded(self):
        r = admin_api.Rollup(clock=lambda: 86400 * 10)
        for i in range(admin_api.NAMES_PER_DAY + 50):
            r.feed("rejected", {"mode": "http", "reason": "unknown secret name", "client_name": "a",
                                "names": ["bogus-%d" % i]}, ts=86400 * 9)
        day = r._days["1970-01-10"]
        self.assertEqual(len(day["cred"]), admin_api.NAMES_PER_DAY + 1)
        self.assertEqual(day["cred"]["(other)"], {"unknown_credential": 50})
        self.assertEqual(day["client"]["a"], {"unknown_credential": admin_api.NAMES_PER_DAY + 50})

    def test_days_window_and_trim(self):
        r = admin_api.Rollup(clock=lambda: 86400 * 100)
        for d in range(60, 100):
            r.feed("client_auth_failed", {}, ts=86400 * d)
        self.assertLessEqual(len(r._days), admin_api.MAX_DAYS + 2)
        self.assertEqual(len(r.snapshot(3, frozenset())["auth"]), 3)

    def test_backfill_reads_only_records_before_the_start(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "a.jsonl")
        with open(p, "w") as f:
            for seq, reason in ((1, "bad url"), (2, "bad url"), (3, "bad url")):
                f.write(json.dumps({"seq": seq, "ts": 86400 * 5, "event": "rejected", "mode": "http",
                                    "reason": reason, "client_name": "a", "names": ["svc"]}) + "\n")
            f.write("not json\n")
            for odd in ({"seq": True, "ts": 86400 * 5, "event": "client_auth_failed"},
                        {"seq": 1, "ts": 1e300, "event": "client_auth_failed"},
                        {"seq": 1, "ts": 86400 * 5, "event": "client_auth_failed", "suppressed": "x"},
                        {"seq": 1, "ts": 86400 * 5, "event": "rejected", "mode": "http", "reason": ["x"]}):
                f.write(json.dumps(odd) + "\n")
        r = admin_api.Rollup(clock=lambda: 86400 * 6)
        r.backfill(p, 3)
        self.assertTrue(r.available)
        snap = r.snapshot(7, frozenset({"svc"}))
        self.assertEqual(snap["by_client"][0]["classes"], {"bad_url": 2})
        self.assertEqual(snap["auth"][0]["client_auth_failed"], 1)       # the odd "suppressed" counts as none
        r2 = admin_api.Rollup()
        r2.backfill(os.path.join(d, "missing"), 1)          # no log yet: nothing to count, still available
        self.assertTrue(r2.available)
        r3 = admin_api.Rollup()
        r3.backfill(os.path.join(d, "nodir", "a.jsonl"), 1)
        self.assertFalse(r3.available)
        r4 = admin_api.Rollup()
        r4.backfill(None, 1)                                # no audit log configured
        self.assertFalse(r4.available)

    def test_a_real_bad_request_is_counted_by_client_and_credential(self):
        self.turn_on()
        code, _ = self.api("POST", "/v1/requests", {"mode": "http", "names": ["svc"], "method": "GET",
                                                    "url": "ftp://x", "headers": {}})
        self.assertEqual(code, 400)
        code, _ = self.api("POST", "/v1/requests", {"mode": "http", "names": ["nosuch"], "method": "GET",
                                                    "url": "http://127.0.0.1/", "headers": {}})
        self.assertEqual(code, 400)
        self.assertEqual(self.jadmin("/failures")[1]["by_client"], [])     # today is never shown
        self.broker.admin_rollup.clock = lambda: time.time() + 86400
        body = self.jadmin("/failures")[1]
        self.assertTrue(body["available"])
        by_client = {r["client"]: r["classes"] for r in body["by_client"]}
        self.assertEqual(by_client["test-agent"], {"bad_url": 1, "unknown_credential": 1})
        self.assertEqual([r["credential"] for r in body["by_credential"]], ["svc"])   # "nosuch" is not live

    def test_internal_secret_is_counted_as_unknown_and_never_by_name(self):
        real = type(self.broker)._internal_secrets
        self.broker._internal_secrets = lambda: (frozenset({"other"}), frozenset({"other"}))
        self.addCleanup(lambda: setattr(self.broker, "_internal_secrets", real.__get__(self.broker)))
        self.turn_on()
        code, text = self.api("POST", "/v1/requests", {"mode": "http", "names": ["other"], "method": "GET",
                                                       "url": "http://127.0.0.1/", "headers": {}})
        self.assertEqual(code, 400, text)
        self.assertIn("unknown secret name", text)
        self.assertTrue(self.events("internal_secret_refused"))
        self.broker.admin_rollup.clock = lambda: time.time() + 86400
        body = self.jadmin("/failures")[1]
        self.assertEqual({r["client"]: r["classes"] for r in body["by_client"]},
                         {"test-agent": {"unknown_credential": 1}})
        self.assertEqual(body["by_credential"], [])                 # "other" is internal: not live for agents


# ---------------------------------------------------------------------------------------------- the switch
class Switch(ABase):
    def test_csrf_is_required(self):
        code, _, _ = self.post("/clients/admin_read", {"id": self.agent_id, "hours": "8"}, csrf="bad")
        self.assertNotEqual(code, 303)
        self.assertFalse(self.broker.clients.admin_read_ok(self.agent_id))

    def test_only_the_offered_durations(self):
        for h in ("1", "24", "9999", "-8", "", "8.0"):
            code, _, hdr = self.turn_on(hours=h)
            self.assertEqual(code, 303)
            self.assertIn("note=adminbad", hdr["Location"])
        self.assertFalse(self.broker.clients.admin_read_ok(self.agent_id))
        _, _, hdr = self.turn_on(hours="168")
        self.assertIn("note=adminon", hdr["Location"])
        self.assertEqual(self.broker.clients.admin_read_state(self.agent_id)["hours"], 168)

    def test_turn_off(self):
        self.turn_on()
        _, _, hdr = self.turn_on(hours="0")
        self.assertIn("note=adminoff", hdr["Location"])
        self.assertEqual(self.admin("/clients")[0], 403)
        self.assertEqual([r["hours"] for r in self.events("client_admin_read_set")], [8, 0])

    def test_expiry_uses_the_monotonic_clock_and_is_logged_once(self):
        self.turn_on()
        self.offset = 10 * 86400                    # the wall clock jumping does not matter
        self.assertEqual(self.admin("/clients")[0], 200)
        self.mono.t += 8 * 3600
        self.assertEqual(self.admin("/clients")[0], 403)
        self.broker.sweep_admin_read()
        self.broker.sweep_admin_read()
        self.assertEqual(len(self.events("client_admin_read_expired")), 1)

    def test_disable_revoke_remove_end_it_and_enable_does_not_bring_it_back(self):
        c = self.new_client("box")
        self.turn_on(c["id"])
        self.assertEqual(self.admin("/clients", key=c["secret"])[0], 200)
        self.post("/clients/disable", {"id": c["id"]})
        self.post("/clients/enable", {"id": c["id"]})
        self.assertEqual(self.admin("/clients", key=c["secret"])[0], 403)
        _, _, hdr = self.turn_on(c["id"])
        self.assertIn("note=adminon", hdr["Location"])
        self.post("/clients/revoke", {"id": c["id"]})
        self.assertFalse(self.broker.clients.admin_read_ok(c["id"]))
        _, _, hdr = self.turn_on(c["id"])
        self.assertIn("note=adminnotact", hdr["Location"])
        self.assertTrue(self.broker.clients.admin_reads(c["id"]))
        _, _, hdr = self.post("/clients/remove", {"id": c["id"]})
        self.assertIn("note=removed", hdr["Location"])
        self.assertEqual(self.broker.clients.admin_reads(c["id"]), [])
        self.assertNotIn(c["id"], self.broker.clients._admin)

    def test_missing_client(self):
        _, _, hdr = self.turn_on("nosuch")
        self.assertIn("note=missing", hdr["Location"])

    def test_the_role_is_never_written_to_the_client_file(self):
        self.turn_on()
        self.admin("/clients")
        store = self.broker.clients
        with store._lock:
            self.assertTrue(store._save_locked())
        with open(store._path) as f:
            text = f.read()
        self.assertIn(self.agent_id, text)                          # positive control: this is the file
        for w in ("until_wall", "admin_read", '"hours"', "admin"):
            self.assertNotIn(w, text)

    def test_a_new_store_starts_with_every_role_off(self):
        self.turn_on()
        store = type(self.broker.clients)(self.broker.clients._path, lambda *a, **k: None, self.broker.clients.cfg)
        self.assertFalse(store.admin_read_ok(self.agent_id))

    def test_clients_page_shows_the_switch_and_the_reads(self):
        code, page, _ = self.get("/clients")
        self.assertEqual(code, 200)
        self.assertIn("Admin read", page)
        self.assertIn("action='/clients/admin_read'", page.replace('"', "'"))
        self.assertIn("8 hours", page)
        self.assertIn("7 days", page)
        self.assertNotIn("Turn off", page)
        self.turn_on()
        self.admin("/broker")
        page = self.get("/clients")[1]
        self.assertIn("admin read until", page)
        self.assertIn("Turn off", page)
        self.assertIn("Admin reads", page)
        self.assertRegex(page, r"read <b>broker</b>")
        self.assertIn("Admin read is on", tc.unshield(self.get("/clients?note=adminon")[1]))


class EventNames(unittest.TestCase):
    def test_every_admin_event_is_classified(self):
        for e in ("admin_read", "admin_read_refused"):
            self.assertIn(e, audit_api.WHITELIST)
        self.assertEqual(set(audit_api.WHITELIST["admin_read"]), {"view", "rows"})
        self.assertEqual(set(audit_api.WHITELIST["admin_read_refused"]), {"reason"})
        self.assertTrue(re.fullmatch(r"[a-z_]+", "admin_read"))


if __name__ == "__main__":
    unittest.main()
