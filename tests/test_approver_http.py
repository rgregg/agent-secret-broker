"""The approver API's HTTP routes on the client listener (/v1/approver/*): OIDC bearer auth,
rate limits, coalesced refusal audit, body caps, the long poll, decide and app presence.
A local stub issuer serves the discovery document and JWKS; tokens are signed with real keys."""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import json
import os
import sys
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_e2e as t  # noqa: E402  (module import only)
from test_approver_oidc import Key  # noqa: E402  (signing helper only)

from secret_broker import destguard as _destguard  # noqa: E402
_destguard.allow_loopback_for_tests()   # the stub issuer lives on 127.0.0.1; no config key does this
from secret_broker import approver_api, audit_api, notify, presence  # noqa: E402
from secret_broker.notify import FakeNotifier  # noqa: E402

CLIENT = "asb-app"
P = "/v1/approver"


class Issuer:
    """An in-process OIDC issuer: discovery + JWKS over plain http on loopback."""

    def __init__(self, *keys):
        self.keys, self.down = list(keys), False
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if outer.down:
                    self.send_response(500)
                    self.send_header("Content-Length", "0")
                    return self.end_headers()
                if self.path.endswith("/.well-known/openid-configuration"):
                    body = {"issuer": outer.url, "jwks_uri": outer.url + "/jwks"}
                elif self.path.endswith("/jwks"):
                    body = {"keys": [k.jwk for k in outer.keys]}
                else:
                    self.send_response(404)
                    self.send_header("Content-Length", "0")
                    return self.end_headers()
                raw = json.dumps(body).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_address[1]}/realms/home"

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


_KEY = Key("k1")            # RSA key generation is slow: one for the whole module


class Base(t.Dashboard):
    configured = True
    issuer_down = False

    def tweak(self, cfg):
        super().tweak(cfg)
        if self.configured:
            cfg["approver_api"] = {"issuer": self.issuer.url, "client_id": CLIENT}

    def setUp(self):
        self.key = _KEY
        self.issuer = Issuer(self.key)
        self.issuer.down = self.issuer_down
        self.addCleanup(self.issuer.close)
        super().setUp()

    def token(self, **claims):
        c = {"iss": self.issuer.url, "aud": CLIENT, "preferred_username": "alice",
             "exp": time.time() + 600, "iat": time.time()}
        c.update(claims)
        return self.key.token(c)

    def app(self, method, path, body=None, token="valid", headers=None, raw=None):
        """-> (status, headers, parsed JSON or None)."""
        h = {"Content-Type": "application/json"}
        if token == "valid":
            token = self.token()
        if token is not None:
            h["Authorization"] = "Bearer " + token
        h.update(headers or {})
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        r = urllib.request.Request(self.base + path, data=data, method=method, headers=h)
        try:
            with urllib.request.urlopen(r, timeout=30) as resp:
                code, hdrs, text = resp.status, resp.headers, resp.read()
        except urllib.error.HTTPError as e:
            code, hdrs, text = e.code, e.headers, e.read()
        try:
            return code, hdrs, json.loads(text)
        except ValueError:
            return code, hdrs, None

    def audit_text(self):
        with open(self.audit) as f:
            return f.read()


for _n in dir(t.Dashboard):         # reuse its helpers, not its tests
    if _n.startswith("test"):
        setattr(Base, _n, None)


class NoConfig(Base):
    configured = False

    def test_all_paths_404_without_config(self):
        self.assertIsNone(self.broker.approver)
        for method, path, body in (("GET", P + "/config", None), ("GET", P + "/pending", None),
                                   ("GET", P + "/pending?since=0&wait=5", None),
                                   ("POST", P + "/decide", {"id": "x", "decision": "deny"}),
                                   ("POST", P + "/presence", {"active": True}),
                                   ("GET", P, None), ("GET", P + "/nope", None),
                                   ("PUT", P + "/config", {}), ("DELETE", P + "/pending", None)):
            for tok in (None, "valid"):
                code, _, got = self.app(method, path, body, token=tok)
                self.assertEqual((code, got), (404, {"error": "not found"}), (method, path, tok))
        self.assertEqual(self.events("approver_auth_refused"), [])


class Routes(Base):
    def test_config_unauthenticated(self):
        code, hdrs, got = self.app("GET", P + "/config", token=None)
        self.assertEqual(code, 200)
        self.assertEqual(got, {"issuer": self.issuer.url, "client_id": CLIENT,
                               "scopes": ["openid", "profile", "offline_access"], "api_version": 7,
                               "web_url": "https://secrets.example"})
        self.assertEqual(hdrs.get("Content-Type"), "application/json")

    def test_config_web_url_only_when_plain(self):
        # The apps open it as the broker's web page: a trailing / is dropped, anything odd is left out.
        cases = {"https://secrets.example/": "https://secrets.example",
                 "https://secrets.example/asb": "https://secrets.example/asb",
                 "http://127.0.0.1:8080": "http://127.0.0.1:8080",
                 "https://u@secrets.example": None, "https://secrets.example/?x=1": None,
                 "https://secrets.example/#f": None, "ftp://secrets.example": None, "": None, None: None}
        for base, want in cases.items():
            self.assertEqual(approver_api._web_url(base), want, base)
        with mock.patch.dict(self.broker.cfg, {"approve_base_url": "javascript:alert(1)"}):
            got = self.app("GET", P + "/config", token=None)[2]
        self.assertNotIn("web_url", got)

    def test_unknown_path_404_and_wrong_method_405(self):
        self.assertEqual(self.app("GET", P + "/nope")[0], 404)
        self.assertEqual(self.app("POST", P + "/pending", {})[0], 405)
        self.assertEqual(self.app("GET", P + "/decide")[0], 405)
        self.assertEqual(self.app("PUT", P + "/presence", {})[0], 405)

    def test_client_key_refused_on_approver(self):
        for tok in (None, "valid"):
            code, _, got = self.app("GET", P + "/pending", token=tok, headers={"X-Client-Key": t.KEY})
            self.assertEqual((code, got), (401, {"error": "unauthorized"}), tok)
        code, _, _ = self.app("POST", P + "/presence", {"active": True}, token=None,
                              headers={"X-Client-Key": t.KEY})
        self.assertEqual(code, 401)
        self.assertEqual(self.broker.presence._users, {})
        rid = self.ask()
        for tok in (None, "valid"):         # an agent cannot forge a display ack either
            code, _, _ = self.app("POST", P + "/displayed", {"id": rid, "device": "mac", "alert": "shown"},
                                  token=tok, headers={"X-Client-Key": t.KEY})
            self.assertEqual(code, 401, tok)
        self.assertEqual(self.broker._acks, {})

    def test_jwt_refused_on_v1_requests(self):
        url = f"http://127.0.0.1:{self.up.server_address[1]}/x"
        code, _, _ = self.app("POST", "/v1/requests", {"mode": "http", "names": ["svc"],
                                                        "method": "GET", "url": url})
        self.assertEqual(code, 401)
        self.assertEqual(self.broker._by_id, {})
        self.assertEqual(self.app("GET", "/v1/status")[0], 401)

    def test_each_refusal_audited_without_token(self):
        bad = {"expired": self.token(exp=time.time() - 3600),
               "user": self.token(preferred_username="mallory"),
               "audience": self.token(aud="someone-else"),
               "issuer": self.token(iss="https://evil.example"),
               "malformed": "not.a.jwt",
               "signature": self.token()[:-6] + "AAAAAA"}
        for reason, tok in bad.items():
            code, hdrs, got = self.app("GET", P + "/pending", token=tok)
            self.assertEqual((code, got), (401, {"error": "unauthorized"}), reason)
            self.assertEqual(hdrs.get("WWW-Authenticate"), "Bearer")
        self.assertEqual(self.app("GET", P + "/pending", token=None)[0], 401)
        evs = self.events("approver_auth_refused")
        self.assertEqual(sorted(e["reason"] for e in evs), sorted(list(bad) + ["missing"]))
        for e in evs:
            self.assertEqual(set(e) - {"time", "ts", "seq", "prev", "event"}, {"reason", "peer"})
            self.assertIn(e["reason"], approver_api.oidc.REASONS)
            self.assertIsNone(audit_api.redact(e))          # never in the agent's audit view
        text = self.audit_text()
        for tok in bad.values():
            self.assertNotIn(tok, text)
            self.assertNotIn(tok.split(".")[-1], text)
        self.assertNotIn("mallory", text)

    def test_refusals_coalesced_per_window(self):
        clock = [1000.0]
        self.broker.approver.clock = lambda: clock[0]
        tok = self.token(exp=time.time() - 3600)
        for _ in range(3):
            self.assertEqual(self.app("GET", P + "/pending", token=tok)[0], 401)
        self.assertEqual(self.app("GET", P + "/pending", token="x")[0], 401)    # another reason: own line
        evs = self.events("approver_auth_refused")
        self.assertEqual([(e["reason"], e.get("suppressed")) for e in evs],
                         [("expired", None), ("malformed", None)])
        clock[0] += 61
        self.assertEqual(self.app("GET", P + "/pending", token=tok)[0], 401)
        evs = self.events("approver_auth_refused")
        self.assertEqual((evs[-1]["reason"], evs[-1]["suppressed"]), ("expired", 2))

    def test_body_over_4k_is_413(self):
        for path in ("/decide", "/presence"):
            code, _, got = self.app("POST", P + path, raw=b'{"a": "' + b"x" * 5000 + b'"}')
            self.assertEqual((code, got), (413, {"error": "request too large"}), path)
        code, _, _ = self.app("POST", P + "/presence", raw=b"not json")
        self.assertEqual(code, 400)

    def test_rate_limit_valid_and_shared_invalid_bucket(self):
        bad = self.token(preferred_username="mallory")
        limit = self.broker.APP_UNAUTH_LIMIT_PER_MIN
        for _ in range(limit):
            self.assertEqual(self.app("GET", P + "/pending", token=bad)[0], 401)
        code, _, got = self.app("GET", P + "/pending", token="garbage")       # the shared bucket
        self.assertEqual(code, 429)
        self.assertEqual(self.app("GET", P + "/pending", token=None)[0], 429)
        self.assertEqual(self.broker._app_rate, {})          # bad tokens made no per-source state
        tok = self.token()
        for i in range(self.broker.APP_LIMIT_PER_MIN):       # a valid token still works
            self.assertEqual(self.app("GET", P + "/pending", token=tok)[0], 200, i)
        code, hdrs, got = self.app("GET", P + "/pending", token=tok)
        self.assertEqual((code, got), (429, {"error": "rate limited"}))
        self.assertEqual(hdrs.get("Retry-After"), "60")
        self.assertEqual(len(self.events("approver_rate_limited")), 2)      # first drop per bucket


class Link(Base):
    """`/approver/link` on the approval site: tells the signed-in approver's app where the client API is."""
    api_url = "https://secrets-api.example.com"
    STATE = "s" * 43

    def tweak(self, cfg):
        super().tweak(cfg)
        if self.api_url:
            cfg["approver_api"]["api_url"] = self.api_url

    def link(self, query, user="alice"):
        class NoFollow(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        r = urllib.request.Request(self.abase + "/approver/link" + query, headers={"X-authentik-username": user})
        try:
            resp = urllib.request.build_opener(NoFollow).open(r, timeout=10)
            return resp.status, resp.headers, resp.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.headers, e.read().decode()

    def test_redirects_back_to_the_app_with_the_api_url(self):
        code, hdrs, _ = self.link("?state=" + self.STATE)
        self.assertEqual(code, 303)
        self.assertEqual(hdrs.get("Location"), "asb-approver://link?state=" + self.STATE
                         + "&api_url=https%3A%2F%2Fsecrets-api.example.com")
        self.assertEqual(hdrs.get("Cache-Control"), "no-store")
        self.assertEqual([e["status"] for e in self.events("approver_link")], [303])

    def test_only_for_the_approver(self):
        code, hdrs, body = self.link("?state=" + self.STATE, user="mallory")
        self.assertEqual(code, 403)
        self.assertIsNone(hdrs.get("Location"))
        self.assertNotIn("secrets-api", body)
        self.assertEqual(self.events("approver_link"), [])

    def test_bad_state_is_400(self):
        bad = ("", "?state=", "?state=short", "?state=" + "a" * 129, "?state=bad%20chars" + "x" * 20,
               "?state=" + self.STATE + "&state=" + self.STATE,
               "?state=" + self.STATE + "%0a", "?state=" + self.STATE + "%0d%0a")     # `$` would take these
        for q in bad:
            code, hdrs, body = self.link(q)
            self.assertEqual(code, 400, q)
            self.assertIsNone(hdrs.get("Location"), q)
            self.assertNotIn("secrets-api", body, q)
            self.assertIn("alice", body, q)        # the page header names the signed-in user
        self.assertEqual([e["status"] for e in self.events("approver_link")], [400] * len(bad))


class LinkWithoutApiUrl(Link):
    api_url = None

    def test_redirects_back_to_the_app_with_the_api_url(self):
        code, hdrs, body = self.link("?state=" + self.STATE)
        self.assertEqual(code, 404)
        self.assertIsNone(hdrs.get("Location"))
        self.assertIn("approver_api.api_url", body)
        self.assertEqual([e["status"] for e in self.events("approver_link")], [404])


class LinkWithoutApproverApi(Link):
    configured = False
    api_url = None

    def test_redirects_back_to_the_app_with_the_api_url(self):
        code, hdrs, body = self.link("?state=" + self.STATE)
        self.assertEqual(code, 404)
        self.assertIsNone(hdrs.get("Location"))
        self.assertIn("no approver API", body)
        self.assertEqual([e["status"] for e in self.events("approver_link")], [404])


class Unavailable(Base):
    issuer_down = True

    def test_503_when_jwks_unavailable(self):
        self.assertEqual(len(self.events("approver_api_discovery_failed")), 1)
        code, _, got = self.app("GET", P + "/pending")
        self.assertEqual((code, got), (503, {"error": "identity provider unavailable"}))
        self.assertEqual([e["reason"] for e in self.events("approver_auth_refused")],
                         ["jwks_unavailable"])
        self.assertEqual(self.app("GET", P + "/config", token=None)[0], 200)
        self.issuer.down = False
        self.broker.approver.verifier._last_fetch = None        # the once-a-minute refetch is due
        self.assertEqual(self.app("GET", P + "/pending")[0], 200)


class Pending(Base):
    def test_pending_lists_and_long_polls(self):
        code, hdrs, got = self.app("GET", P + "/pending")
        self.assertEqual((code, got["requests"]), (200, []))
        self.assertIsNone(hdrs.get("Retry-After"))
        v0 = got["version"]
        out = {}

        def poll():
            t0 = time.time()
            out["r"] = self.app("GET", f"{P}/pending?since={v0}&wait=5")
            out["dt"] = time.time() - t0
        th = threading.Thread(target=poll)
        th.start()
        time.sleep(0.3)
        rid = self.ask()
        self.broker.flush_notifications(10)
        th.join(10)
        code, hdrs, got = out["r"]
        self.assertEqual(code, 200)
        self.assertGreater(got["version"], v0)
        self.assertLess(out["dt"], 4.5)
        self.assertIsNone(hdrs.get("Retry-After"))
        _, _, got = self.app("GET", P + "/pending")
        self.assertEqual([r["id"] for r in got["requests"]], [rid])
        self.assertEqual(got["requests"][0]["actions"][0], "deny")
        rid2 = self.ask("/y")
        _, _, got = self.app("GET", P + "/pending")
        self.assertEqual([r["id"] for r in got["requests"]], [rid, rid2])     # oldest first

    def test_wait_capped_at_25(self):
        feed = self.broker.approver.feed
        seen = []

        def fake_wait(since, timeout, fp):
            seen.append(timeout)
            return feed.version + 1
        with mock.patch.object(feed, "wait", fake_wait):
            self.assertEqual(self.app("GET", f"{P}/pending?since=0&wait=600")[0], 200)
            self.assertEqual(self.app("GET", f"{P}/pending?since=0&wait=3")[0], 200)
            self.assertEqual(self.app("GET", f"{P}/pending")[0], 200)
        self.assertEqual(seen, [25, 3, 0])

    def test_bad_query_is_400(self):
        for q in ("since=x", "wait=-1", "wait=1.5", "since=" + "9" * 30):
            self.assertEqual(self.app("GET", f"{P}/pending?{q}")[0], 400, q)

    def test_waiter_cap_answers_at_once_with_retry_after(self):
        feed = self.broker.approver.feed
        feed.max_waiters = 0
        v = self.app("GET", P + "/pending")[2]["version"]
        t0 = time.time()
        code, hdrs, got = self.app("GET", f"{P}/pending?since={v}&wait=5")
        self.assertLess(time.time() - t0, 2)
        self.assertEqual((code, got["version"]), (200, v))
        self.assertEqual(hdrs.get("Retry-After"), "2")
        # an unknown `since` (broker restarted) answers at once without asking the app to back off
        code, hdrs, _ = self.app("GET", f"{P}/pending?since={v + 100}&wait=5")
        self.assertEqual(code, 200)
        self.assertIsNone(hdrs.get("Retry-After"))


class Grants(Base):
    """API version 5: the pending page lists every active timed grant, and the app can end one early."""

    def grant(self, kind="any", minutes=15):
        rid = self.ask()
        self.broker.flush_notifications(10)
        code, _, got = self.app("POST", P + "/decide", {"id": rid, "decision": "approve", "grant_minutes": minutes,
                                                         "grant_kind": kind})
        self.assertEqual((code, got), (200, {"ok": True}))
        self.assertEqual(self.result(rid)["status"], "approved")
        (g,) = self.broker.active_grants()
        return g

    def test_the_page_lists_it_with_its_words_client_and_end(self):
        _, _, got = self.app("GET", P + "/pending")
        self.assertEqual(got["grants"], [])
        g = self.grant()
        _, _, got = self.app("GET", P + "/pending")
        (row,) = got["grants"]
        self.assertEqual((row["id"], row["kind"], row["credentials"], row["minutes"]), (g["id"], "any", ["svc"], 15))
        self.assertEqual(row["until"], int(g["expires_at"]))
        self.assertTrue(0 < row["remaining_s"] <= 900)
        self.assertTrue(row["covers"].startswith("everything with this credential"), row["covers"])
        self.assertEqual(row["client"], g["client"])
        self.assertTrue(row["client_name"])
        self.assertEqual(self.app("GET", P + "/config", token=None)[2]["api_version"], 7)

    def test_the_app_revokes_it_and_the_next_request_asks(self):
        g = self.grant()
        self.assertEqual(self.result(self.ask("/again"))["status"], "approved")       # covered while it lasts
        v = self.app("GET", P + "/pending")[2]["version"]
        code, _, got = self.app("POST", P + "/grants/revoke", {"id": g["id"]})
        self.assertEqual((code, got), (200, {"ok": True}))
        self.assertEqual(self.broker.active_grants(), [])
        page = self.app("GET", P + "/pending")[2]
        self.assertEqual(page["grants"], [])
        self.assertGreater(page["version"], v)                  # the long poll is woken
        (ev,) = self.events("grant_revoked")
        self.assertEqual((ev["grant_id"], ev["revoked_by"]), (g["id"], "app:alice"))
        rid = self.ask("/later")
        self.assertEqual(self.broker._by_id[rid].status, "pending")
        self.assertEqual(self.app("POST", P + "/grants/revoke", {"id": g["id"]})[0], 404)   # already gone

    def test_bad_bodies_and_unknown_ids(self):
        self.grant()
        for body in ({}, {"id": 5}, {"id": "../x"}, {"id": "abc", "all": True}, ["x"], {"id": "A" * 17}):
            self.assertEqual(self.app("POST", P + "/grants/revoke", body)[0], 400, body)
        self.assertEqual(self.app("POST", P + "/grants/revoke", {"id": "00000000"})[0], 404)
        self.assertEqual(len(self.broker.active_grants()), 1)
        self.assertEqual(self.app("POST", P + "/grants/revoke", {"id": "00000000"}, token=None)[0], 401)
        self.assertEqual(self.app("GET", P + "/grants/revoke")[0], 405)

    def test_history_says_which_always_it_was(self):
        rid = self.ask()
        self.broker.flush_notifications(10)
        self.assertEqual(self.app("POST", P + "/decide", {"id": rid, "decision": "approve", "always": True,
                                                         "grant_kind": "any"})[:3:2], (200, {"ok": True}))
        self.assertEqual(self.result(rid)["status"], "approved")
        code, _, got = self.app("GET", P + "/history/request?id=" + rid)      # through the folded history
        self.assertEqual((code, got["scope"]), (200, "always: everything on this credential"))

    def test_an_older_standing_always_is_neither_listed_nor_revoked_here(self):
        rid = self.ask()
        self.broker.flush_notifications(10)
        self.assertEqual(self.app("POST", P + "/decide", {"id": rid, "decision": "approve", "always": True})[0], 400)
        self.assertEqual(self.broker.decide_via("dashboard", rid, "approve", "alice", always=True)[0], 200)  # an older page
        self.result(rid)
        (row,) = [r for r in self.broker.standing_rows() if r["kind"] == "always"]
        page = self.app("GET", P + "/pending")[2]
        self.assertEqual((page["grants"], page["always_grants"]), ([], []))
        self.assertEqual(self.app("POST", P + "/grants/revoke", {"id": row["id"]})[0], 404)
        self.assertEqual(len([r for r in self.broker.standing_rows() if r["kind"] == "always"]), 1)

    def test_an_always_grant_is_listed_apart_and_revoked_here(self):
        rid = self.ask()
        self.broker.flush_notifications(10)
        code, _, got = self.app("POST", P + "/decide", {"id": rid, "decision": "approve", "always": True,
                                                         "grant_kind": "risk"})
        self.assertEqual((code, got), (200, {"ok": True}))
        self.assertEqual(self.result(rid)["status"], "approved")
        (g,) = self.broker.active_grants()
        page = self.app("GET", P + "/pending")[2]
        self.assertEqual(page["grants"], [])                      # an older app reads `until` as a number
        (row,) = page["always_grants"]
        self.assertEqual((row["id"], row["kind"], row["credentials"]), (g["id"], "risk", ["svc"]))
        self.assertNotIn("until", row)
        self.assertTrue(row["covers"].startswith("anything with this credential rated low or lower"), row["covers"])
        code, _, got = self.app("POST", P + "/grants/revoke", {"id": g["id"]})
        self.assertEqual((code, got), (200, {"ok": True}))
        self.assertEqual(self.broker.active_grants(), [])
        self.assertEqual(self.app("GET", P + "/pending")[2]["always_grants"], [])
        self.assertEqual(self.broker._by_id[self.ask("/later")].status, "pending")

class Decide(Base):
    def test_decide_approves_once(self):
        rid = self.ask()
        self.broker.flush_notifications(10)
        code, _, got = self.app("POST", P + "/decide", {"id": rid, "decision": "approve"})
        self.assertEqual((code, got), (200, {"ok": True}))
        self.assertEqual(self.result(rid)["status"], "approved")
        code, _, got = self.app("POST", P + "/decide", {"id": rid, "decision": "deny"})
        self.assertEqual((code, got), (410, {"ok": False}))
        self.assertEqual(self.app("POST", P + "/decide", {"id": "nope", "decision": "deny"})[0], 404)
        self.assertEqual(self.app("POST", P + "/decide", {"id": rid, "decision": "maybe"})[0], 400)
        self.assertEqual(self.app("POST", P + "/decide", ["x"])[0], 400)
        text = self.audit_text()
        self.assertIn("app:alice", text)
        self.assertNotIn(self.token().split(".")[-1], text)


class History(Base):
    """GET /history and /history/request: the approval site's History list and detail pop-over as JSON."""

    def decided(self, decision="approve", path="/x", **extra):
        rid = self.ask(path)
        self.broker.flush_notifications(10)
        code, _, _ = self.app("POST", P + "/decide", {"id": rid, "decision": decision, **extra})
        self.assertEqual(code, 200)
        self.result(rid)
        return rid

    def test_needs_the_bearer_token(self):
        for path in ("/history", "/history/request?id=abcdefgh12"):
            code, _, got = self.app("GET", P + path, token=None)
            self.assertEqual((code, got), (401, {"error": "unauthorized"}), path)
            self.assertEqual(self.app("GET", P + path, headers={"X-Client-Key": "k"})[0], 401, path)
            self.assertEqual(self.app("POST", P + path, {})[0], 405, path)

    def test_lists_finished_requests_newest_first_without_pending_ones(self):
        approved = self.decided("approve", "/first?token=hunter2")
        waiting = self.ask("/third")
        denied = self.decided("deny", "/second")        # a denial holds new requests for svc back a while
        code, hdrs, got = self.app("GET", P + "/history")
        self.assertEqual(code, 200)
        self.assertEqual(hdrs.get("Cache-Control"), "no-store")
        ids = [r["id"] for r in got["requests"]]
        self.assertEqual(ids[:2], [denied, approved])
        self.assertNotIn(waiting, ids)
        self.assertEqual(got["total"], len(ids))
        a, d = got["requests"][1], got["requests"][0]
        self.assertEqual((a["outcome"], a["credentials"], a["mode"], a["mode_label"]),
                         ("approved", ["svc"], "http", "web request"))
        self.assertTrue(a["what"].startswith("GET http://127.0.0.1:"), a["what"])
        self.assertTrue(a["what"].endswith("/first?..."), a["what"])         # never the query string
        self.assertEqual((a["decided_by"], a["channel"], a["scope"]), ("app:alice", "the approver app", "once"))
        self.assertGreaterEqual(a["decided"], a["requested"])
        self.assertEqual((d["outcome"], d["scope"]), ("denied", "denied"))
        self.assertNotIn("hunter2", json.dumps(got))

    def test_limit(self):
        for i in range(3):
            self.decided("approve", f"/n{i}")
        got = self.app("GET", P + "/history?limit=2")[2]
        self.assertEqual((len(got["requests"]), got["total"]), (2, 3))
        self.assertEqual(len(self.app("GET", P + "/history?limit=0")[2]["requests"]), 1)
        for q in ("limit=x", "limit=-1", "limit=1.5"):
            self.assertEqual(self.app("GET", P + "/history?" + q)[0], 400, q)

    def test_detail(self):
        rid = self.decided("approve", "/one?secret=hunter2")
        code, _, got = self.app("GET", P + "/history/request?id=" + rid)
        self.assertEqual(code, 200)
        self.assertEqual((got["id"], got["outcome"], got["scope"], got["decided_by"]),
                         (rid, "approved", "once", "app:alice"))
        req = [f for f in got["fields"] if f["label"] == "Request"]
        self.assertEqual(len(req), 1)
        self.assertTrue(req[0]["code"])
        self.assertTrue(req[0]["value"].endswith("/one?..."))
        events = [e["event"] for e in got["timeline"]]
        self.assertEqual(events[0], "requested")
        self.assertIn("decided", events)
        self.assertNotIn("hunter2", json.dumps(got))
        viewed = self.events("request_detail_viewed")[-1]
        self.assertEqual((viewed["request_id"], viewed["channel"], viewed["client_ip"]), (rid, "app", "127.0.0.1"))

    def test_retained_exec_fingerprints_only_when_well_formed(self):
        from secret_broker import approver_history as h
        good = "SHA256:" + "A" * 43
        rec = {"exec": {"host": "nas", "presented_fp": good, "pinned_fp": "<b>not a fingerprint</b>", "shown": "uptime"}}

        class Store:
            def get(self, rid):
                return rec, "ok"
        broker = mock.Mock(details=Store(), details_cfg={"retention_days": 7})
        got, note = h._retained(broker, {"id": "abcdefgh12", "mode": "exec", "scripts": []})
        self.assertIsNone(note)
        self.assertEqual((got["exec"]["presented_fp"], got["exec"]["pinned_fp"]), (good, None))

    def test_detail_refusals(self):
        waiting = self.ask("/w")
        self.assertEqual(self.app("GET", P + "/history/request?id=" + waiting)[:3:2], (409, {"error": "still waiting"}))
        self.assertEqual(self.app("GET", P + "/history/request?id=nosuchrequest1")[:3:2], (404, {"error": "not found"}))
        for q in ("", "?id=", "?id=a/b", "?id=short", "?id=abcdefgh12&id=abcdefgh13"):
            self.assertEqual(self.app("GET", P + "/history/request" + q)[0], 400, q)


class Scope(unittest.TestCase):
    """What a person's decision covered, from its `decided` event."""

    def test_words(self):
        from secret_broker import approver_history as h
        self.assertEqual(h.scope({"decision": "deny"}), "denied")
        self.assertEqual(h.scope({"decision": "approve"}), "once")
        self.assertEqual(h.scope({"decision": "approve", "grant_minutes": 15, "grant_kind": "exact"}),
                         "for 15 min: this exact request")
        self.assertEqual(h.scope({"decision": "approve", "grant_minutes": 60, "grant_kind": "any"}),
                         "for 60 min: everything on this credential")
        self.assertEqual(h.scope({"decision": "approve", "grant_minutes": 60, "grant_kind": "risk"}),
                         "for 60 min: up to its risk rating")
        self.assertEqual(h.scope({"decision": "approve", "always_requested": True, "always_kind": "any"}),
                         "always: everything on this credential")
        self.assertEqual(h.scope({"decision": "approve", "grant_minutes": 30}), "for 30 min")
        self.assertEqual(h.scope({"decision": "approve", "always_requested": True}), "always (a standing rule)")
        self.assertEqual(h.scope({"decision": "approve", "always_requested": True, "always_bound": "script"}),
                         "always, for this script")
        self.assertEqual(h.scope({"decision": "approve", "ssh_rule_requested": True}), "always, for this server")

    def test_details_shown_as_the_page_shows_them(self):
        from secret_broker import approver_history as h
        rec = {"text": "ok\u202eevil\u200b\nnext", "n": 3, "nested": [{"k": "caf\u00e9"}], "b": None, "f": object()}
        self.assertEqual(h.displayable(rec), {"text": "ok?evil?\nnext", "n": 3, "nested": [{"k": "caf\u00e9"}],
                                              "b": None, "f": None})
        self.assertEqual(h.displayable({"stdout": "\u0430dmin\tok"}, ascii_only=True), {"stdout": "<U+0430>dmin\tok"})

    def test_yolo_and_expired(self):
        from secret_broker import approver_history as h
        row = {"via": "user", "outcome": "approved", "mode": "http"}
        evs = [{"event": "decided", "ts": 5, "channel": "yolo", "decision": "approve", "yolo": True,
                "yolo_by": "alice"}, {"event": "approved", "ts": 6}]
        self.assertEqual(h.decision(row, evs), {"by": "YOLO mode (turned on by alice)", "channel": "YOLO mode",
                                                "scope": "approved without asking (YOLO mode)", "at": 5})
        row = {"via": None, "outcome": "expired", "mode": "http", "approver": None}
        self.assertEqual(h.decision(row, [{"event": "expired", "ts": 9}]),
                         {"by": None, "channel": None, "scope": "nobody answered: it expired", "at": 9})


class AppPresence(Base):
    ttl = 300

    def setUp(self):
        super().setUp()
        self.wp = FakeNotifier(type_name="webpush")
        self.broker.notifier = notify.MultiNotifier([self.wp])
        self.broker._presence_autostart = False

    MAC = "ryans-mac.local:1"
    TAB = "app-ryans-mac_local_1"

    def active(self, v=True, device=MAC):
        code, _, got = self.app("POST", P + "/presence", {"active": v, "device": device})
        self.assertEqual((code, got), (200, {"ok": True}))

    def poll(self, device=MAC):
        q = "?wait=0&api=4" + ("&device=" + urllib.parse.quote(device) if device is not None else "")
        code, _, _ = self.app("GET", P + "/pending" + q)
        self.assertEqual(code, 200)

    def displayed(self, rid, alert, device=MAC):
        return self.app("POST", P + "/displayed", {"id": rid, "device": device, "alert": alert})

    def held_rid(self):
        self.active()
        self.poll()
        rid = self.ask()
        self.broker.flush_notifications(10)
        self.assertEqual(self.wp.sent, [])
        self.assertIn(rid, self.broker._held)
        self.assertEqual(self.events("notify_held")[-1]["reason"], "awaiting_display_ack")
        return rid

    def test_presence_from_an_app_that_is_not_polling_holds_nothing(self):
        self.active()
        self.assertEqual(list(self.broker.presence._users["alice"]), [self.TAB])
        self.poll(device=None)                      # an older app: polls without saying which device it is
        rid = self.ask()
        self.broker.flush_notifications(10)
        self.assertEqual(len(self.wp.sent), 1)      # sent at once
        self.assertNotIn(rid, self.broker._held)
        self.assertEqual(self.events("notify_held"), [])
        self.assertEqual(self.events("notified")[-1]["path"], "immediate")

    def test_polling_lapses_after_the_grace(self):
        self.active()
        self.poll()
        feed = self.broker.approver.feed
        self.assertTrue(feed.polling(self.TAB))
        real = feed._clock
        feed._clock = lambda: real() + approver_api.POLL_GRACE_S + 1
        self.assertFalse(feed.polling(self.TAB))
        rid = self.ask()
        self.broker.flush_notifications(10)
        self.assertEqual(len(self.wp.sent), 1)
        self.assertNotIn(rid, self.broker._held)

    def test_display_ack_that_breaks_focus_holds_until_the_app_is_inactive(self):
        rid = self.held_rid()
        code, _, got = self.displayed(rid, "breaks_focus")
        self.assertEqual((code, got), (200, {"ok": True, "held": True}))
        (a,) = self.events("notify_display_ack")
        self.assertEqual((a["id"], a["device"], a["alert"], a["outcome"]), (rid, self.MAC, "breaks_focus", "holding"))
        self.broker.presence_clock = lambda: time.time() + 10      # well past ack_s: the ack keeps it held
        self.active()
        self.poll()
        self.broker.presence_tick()
        self.assertEqual(self.wp.sent, [])
        self.active(False)
        self.broker.presence_tick()
        self.assertEqual(len(self.wp.sent), 1)
        self.assertNotIn(rid, self.broker._held)
        self.assertEqual(self.events("notify_released")[-1]["reason"], "presence_lapsed")
        n = self.events("notified")[-1]
        self.assertEqual((n["path"], n["reason"]), ("released", "presence_lapsed"))

    def test_no_display_ack_sends_after_ack_s(self):
        rid = self.held_rid()
        self.broker.presence_tick()
        self.assertEqual(self.wp.sent, [])                      # still inside the ack wait
        self.broker.presence_clock = lambda: time.time() + 5    # ack_s
        self.active()
        self.poll()
        self.broker.presence_tick()
        self.assertEqual(len(self.wp.sent), 1)
        self.assertEqual(self.events("notify_released")[-1]["reason"], "no_display_ack")
        self.assertEqual(self.events("notified")[-1]["path"], "released")
        code, _, got = self.displayed(rid, "shown")                 # a late ack changes nothing
        self.assertEqual((code, got), (200, {"ok": True, "held": False}))
        self.assertEqual(len(self.wp.sent), 1)

    def test_a_banner_hidden_by_focus_sends_at_once(self):
        for alert in ("silenced", "unknown"):
            rid = self.held_rid()
            code, _, got = self.displayed(rid, alert)
            self.assertEqual((code, got), (200, {"ok": True, "held": False}))
            self.broker.flush_notifications(10)
            self.assertNotIn(rid, self.broker._held)
            a = self.events("notify_display_ack")[-1]
            self.assertEqual((a["alert"], a["outcome"], a["why"]), (alert, "ignored", alert))
            self.assertEqual(self.events("notify_released")[-1]["reason"], "no_device_can_alert")
            self.wp.sent.clear()

    def test_a_silenced_app_does_not_stop_a_page_that_shows_it(self):
        self.broker.presence.beat("alice", True, "page1")
        rid = self.held_rid()
        self.displayed(rid, "silenced")
        self.assertIn(rid, self.broker._held)                   # the page may still ack
        self.assertTrue(self.broker.display_ack("alice", rid, "page1", "shown"))
        self.assertEqual(self.events("notify_display_ack")[-1]["device"], "page")
        self.broker.presence_clock = lambda: time.time() + 10
        self.broker.presence.beat("alice", True, "page1")
        self.broker.presence_tick()
        self.assertEqual(self.wp.sent, [])

    def test_the_holding_app_saying_it_can_no_longer_alert_sends_at_once(self):
        rid = self.held_rid()
        self.displayed(rid, "breaks_focus")
        code, _, got = self.displayed(rid, "unknown")       # e.g. time-sensitive turned off, re-acked on relaunch
        self.assertEqual((code, got), (200, {"ok": True, "held": False}))
        self.broker.flush_notifications(10)
        self.assertEqual(len(self.wp.sent), 1)
        self.assertNotIn(rid, self.broker._held)
        a = self.events("notify_display_ack")[-1]
        self.assertEqual((a["alert"], a["outcome"], a["why"]), ("unknown", "dropped", "unknown"))
        self.assertEqual(self.events("notify_released")[-1]["reason"], "no_device_can_alert")

    def test_an_app_ack_holds_only_app_hold_s(self):
        rid = self.held_rid()
        self.displayed(rid, "breaks_focus")
        created = self.broker._by_id[rid].created
        for dt, sent in ((19.5, 0), (20, 1)):               # app_hold_s 20, before fallback_s 60
            self.broker.presence_clock = lambda: created + dt
            self.active()
            self.poll()
            self.broker.presence_tick()
            self.assertEqual(len(self.wp.sent), sent, dt)
        self.assertEqual(self.events("notify_released")[-1]["reason"], "app_hold")

    def test_a_page_that_shows_it_outlasts_the_app_hold_cap(self):
        self.broker.presence.beat("alice", True, "page1")
        rid = self.held_rid()
        self.displayed(rid, "breaks_focus")
        self.broker.display_ack("alice", rid, "page1", "shown")
        created = self.broker._by_id[rid].created
        self.broker.presence_clock = lambda: created + 30
        self.broker.presence.beat("alice", True, "page1")
        self.active()
        self.poll()
        self.broker.presence_tick()
        self.assertEqual(self.wp.sent, [])
        self.assertEqual(self.broker._held[rid]["acked"], "page1")

    def test_an_ack_from_before_the_app_polled_counts_once_it_polls(self):
        self.broker.presence.beat("alice", True, "page1")   # someone is present, so the push waits
        rid = self.ask()
        self.active()                                       # the app is active but not polling yet
        code, _, got = self.displayed(rid, "breaks_focus")
        self.assertEqual(got["held"], False)
        self.assertEqual(self.events("notify_display_ack")[-1]["why"], "not_present")
        self.poll()
        self.broker.presence_tick()
        self.assertEqual(self.broker._held[rid]["acked"], self.TAB)
        self.assertEqual(self.wp.sent, [])

    def test_ack_from_a_device_that_is_not_present_does_not_hold(self):
        rid = self.held_rid()
        code, _, got = self.displayed(rid, "shown", device="other-pc")
        self.assertEqual((code, got), (200, {"ok": True, "held": False}))
        self.assertEqual(self.events("notify_display_ack")[-1]["why"], "not_present")

    def test_displayed_rejects_bad_bodies(self):
        rid = self.ask()
        for body in ({}, {"id": rid, "device": self.MAC}, {"id": rid, "device": self.MAC, "alert": "loud"},
                     {"id": rid, "alert": "shown"}, {"id": rid, "device": "bad device!", "alert": "shown"},
                     {"id": 5, "device": self.MAC, "alert": "shown"}, {"id": "", "device": self.MAC, "alert": "shown"},
                     {"id": rid, "device": self.MAC, "alert": "shown", "x": 1}, [rid]):
            self.assertEqual(self.app("POST", P + "/displayed", body)[0], 400, body)
        self.assertEqual(self.app("POST", P + "/displayed", {"id": rid, "device": self.MAC, "alert": "shown"},
                                  token=None)[0], 401)
        self.assertEqual(self.app("GET", P + "/displayed")[0], 405)

    def test_pending_rejects_a_bad_device(self):
        for d in ("bad device!", "x" * 65, "a\n"):
            code, _, _ = self.app("GET", P + "/pending?wait=0&device=" + urllib.parse.quote(d))
            self.assertEqual(code, 400, d)

    def test_presence_tab_ids(self):
        self.assertEqual(approver_api.presence_tab(None), "app-unknown")
        self.assertEqual(approver_api.presence_tab("a.b:c"), "app-a_b_c")
        tab = approver_api.presence_tab("x" * 64)
        self.assertEqual(tab, ("app-" + "x" * 64)[:32])
        self.assertTrue(presence.TAB_RE.match(tab))

    def test_presence_rejects_bad_bodies(self):
        for body in ({}, {"active": "yes"}, {"active": True, "device": "bad device!"},
                     {"active": True, "extra": 1}, {"active": True, "device": "x" * 65}, [True]):
            self.assertEqual(self.app("POST", P + "/presence", body)[0], 400, body)
        self.assertEqual(self.broker.presence._users, {})


if __name__ == "__main__":
    unittest.main()
