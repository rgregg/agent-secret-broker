"""OAuth 2.0 refresh-token credentials: the broker refreshes the access token itself, stores a rotated refresh
token, and never lets either value reach the agent, the audit log or an error."""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import base64
import json
import os
import sys
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import test_e2e as t  # noqa: E402
from secret_broker import crededitor, errclass  # noqa: E402
from secret_broker import oauth2refresh as oauth2  # noqa: E402
from secret_broker.backends import BackendError  # noqa: E402
from secret_broker.broker import Broker  # noqa: E402

CLIENT_ID, CLIENT_SECRET = "S3CR3T-client-id-0a1", "S3CR3T-client-secret-0a2"
REFRESH0, ACCESS0 = "S3CR3T-refresh-0-aaaa", "S3CR3T-stale-access-0"


class TokenServer(BaseHTTPRequestHandler):
    """The token endpoint (POST /token, rotating refresh tokens like X does) and the API (POST /api)."""
    echo = False

    def log_message(self, *a):
        pass

    def _reply(self, code, obj):
        raw = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        st = self.server.state
        data = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        if self.path == "/api":
            st["api"].append(self.headers.get("Authorization"))
            reply = {"auth": self.headers.get("Authorization")}
            if TokenServer.echo:                    # a hostile or buggy API that reflects what it knows
                reply["echo"] = [CLIENT_SECRET, REFRESH0, st["valid_refresh"]]
            return self._reply(200, reply)
        form = dict(urllib.parse.parse_qsl(data))
        st["grants"].append({"form": form, "auth": self.headers.get("Authorization"), "raw": data})
        if st.get("fail"):
            return self._reply(400, {"error": "invalid_grant", "error_description": "S3CR3T-leaky " + data})
        if form.get("refresh_token") != st["valid_refresh"]:
            return self._reply(400, {"error": "invalid_grant"})
        n = len(st["grants"])
        st["valid_refresh"] = f"S3CR3T-refresh-{n}-bbbb"
        self._reply(200, {"token_type": "bearer", "expires_in": 7200, "scope": "tweet.write",
                          "access_token": f"S3CR3T-access-{n}-cccc", "refresh_token": st["valid_refresh"]})


class Base(t.Harness):
    def setUp(self):
        self.tok = ThreadingHTTPServer(("127.0.0.1", 0), TokenServer)
        self.tok.state = {"api": [], "grants": [], "valid_refresh": REFRESH0}
        threading.Thread(target=self.tok.serve_forever, daemon=True).start()
        self.port = self.tok.server_address[1]
        super().setUp()

    def tearDown(self):
        super().tearDown()
        self.tok.shutdown()
        self.tok.server_close()

    def tweak(self, cfg):
        keys = {"X_CLIENT_ID": "CID", "X_CLIENT_SECRET": "CSEC", "X_REFRESH_TOKEN": "RT", "X_ACCESS_TOKEN": "AT"}
        cfg["_vault"] = {"X": {"notes": json.dumps({"CID": CLIENT_ID, "CSEC": CLIENT_SECRET,
                                                     "RT": REFRESH0, "AT": ACCESS0})}}
        cfg["secrets"]["xacct"] = {
            "vars": {v: {"item": "X", "field": "notes", "key": k} for v, k in keys.items()},
            "allowed_hosts": ["127.0.0.1"],
            "oauth2": {"token_url": f"http://127.0.0.1:{self.port}/token", "client_id": "X_CLIENT_ID",
                       "client_secret": "X_CLIENT_SECRET", "refresh_token": "X_REFRESH_TOKEN",
                       "access_token": "X_ACCESS_TOKEN"}}

    def post(self):
        code, body = self.api("POST", "/v1/requests", {
            "mode": "http", "names": ["xacct"], "method": "POST", "url": f"http://127.0.0.1:{self.port}/api",
            "headers": {"Authorization": "Bearer {{X_ACCESS_TOKEN}}", "Content-Type": "application/json"},
            "body": json.dumps({"text": "hello"})})
        self.assertEqual(code, 202, body)
        _, b = self.api("GET", f"/v1/requests/{json.loads(body)['id']}?wait=5")
        return json.loads(b)

    def stored(self):
        return json.loads(self.broker.backend.get("X", "notes"))

    def audit_text(self):
        with open(self.audit) as f:
            return f.read()


class Refresh(Base):
    def test_first_use_refreshes_sends_the_new_token_and_stores_the_rotation(self):
        r = self.post()
        self.assertEqual(r["http"]["status"], 200)
        st = self.tok.state
        self.assertEqual(len(st["grants"]), 1)
        grant = st["grants"][0]
        self.assertEqual(grant["form"], {"grant_type": "refresh_token", "refresh_token": REFRESH0})
        self.assertEqual(grant["auth"], "Basic " + base64.b64encode(f"{CLIENT_ID}:{CLIENT_SECRET}".encode()).decode())
        self.assertEqual(st["api"], ["Bearer S3CR3T-access-1-cccc"])        # the fresh token, not the stale one
        stored = self.stored()
        self.assertEqual((stored["AT"], stored["RT"]), ("S3CR3T-access-1-cccc", "S3CR3T-refresh-1-bbbb"))
        self.assertEqual((stored["CID"], stored["CSEC"]), (CLIENT_ID, CLIENT_SECRET))
        self.assertIn("Bearer ***", r["http"]["body"])                       # masked, though minted just now
        self.assertNotIn("S3CR3T", json.dumps(r))
        ev = self.events("oauth2_refreshed")
        self.assertEqual([(e["secret"], e["rotated"]) for e in ev], [("xacct", True)])
        self.assertNotIn("S3CR3T", self.audit_text())

    def test_scope_resource_and_audience_are_sent_with_the_refresh_when_set(self):
        o2 = self.broker.cfg["secrets"]["xacct"]["_oauth2"]
        self.assertNotIn("scope", o2)                   # premise: none set by default
        self.post()
        self.assertEqual(self.tok.state["grants"][0]["form"], {"grant_type": "refresh_token", "refresh_token": REFRESH0})
        o2.update(scope="tweet.read offline.access", audience="https://api.example.com/",
                  resource=["https://api.example.com/", "https://upload.example.com/"])
        self.broker.oauth2 = oauth2.Refresher()          # forget the minted token: the next use refreshes
        self.post()
        grant = self.tok.state["grants"][1]
        self.assertEqual(grant["form"]["scope"], "tweet.read offline.access")
        self.assertEqual(grant["form"]["audience"], "https://api.example.com/")
        self.assertEqual(urllib.parse.parse_qs(grant["raw"])["resource"],
                         ["https://api.example.com/", "https://upload.example.com/"])

    def test_a_fresh_token_is_reused_and_an_expiring_one_is_refreshed_with_the_rotated_token(self):
        self.post()
        self.post()
        self.assertEqual(len(self.tok.state["grants"]), 1)                   # still fresh: no second grant
        self.assertEqual(self.tok.state["api"][1], "Bearer S3CR3T-access-1-cccc")
        now = self.broker.oauth2._clock()
        self.broker.oauth2._clock = lambda: now + 7200 - oauth2.EARLY_S + 1
        self.post()
        grants = self.tok.state["grants"]
        self.assertEqual(len(grants), 2)
        self.assertEqual(grants[1]["form"]["refresh_token"], "S3CR3T-refresh-1-bbbb")
        self.assertEqual(self.tok.state["api"][2], "Bearer S3CR3T-access-2-cccc")
        self.assertEqual(self.stored()["RT"], "S3CR3T-refresh-2-bbbb")

    def test_after_a_restart_the_stored_token_is_refreshed_once(self):
        self.post()
        self.broker.oauth2 = oauth2.Refresher()          # a restarted broker knows no expiry
        self.post()
        self.assertEqual([g["form"]["refresh_token"] for g in self.tok.state["grants"]],
                         [REFRESH0, "S3CR3T-refresh-1-bbbb"])

    def test_a_refused_refresh_fails_the_release_with_a_fixed_label_and_changes_nothing(self):
        self.tok.state["fail"] = True
        before = self.stored()
        r = self.post()
        self.assertEqual(r["status"], "failed")
        self.assertEqual(r["error"], "release failed: " + errclass.OAUTH2)
        self.assertEqual(len(self.tok.state["grants"]), 1)                   # premise: the grant was tried
        self.assertEqual(self.tok.state["api"], [])                          # the API was never called
        self.assertEqual(self.stored(), before)
        ev = self.events("oauth2_refresh_failed")
        self.assertEqual([(e["status"], e["error"]) for e in ev], [(400, "invalid_grant")])
        self.assertNotIn("S3CR3T", self.audit_text())
        self.assertNotIn("S3CR3T", json.dumps(r))

    def test_a_failed_store_after_the_grant_fails_closed_and_is_logged(self):
        def boom(*a, **k):
            raise BackendError("vault down")
        self.broker.backend.put = boom
        r = self.post()
        self.assertEqual(r["error"], "release failed: " + errclass.OAUTH2)
        self.assertEqual(len(self.tok.state["grants"]), 1)
        self.assertEqual(self.tok.state["api"], [])
        self.assertEqual([e["secret"] for e in self.events("oauth2_store_failed")], ["xacct"])
        self.assertNotIn("S3CR3T", self.audit_text())

    def test_the_setting_is_never_listed(self):
        code, body = self.api("GET", "/v1/secrets")
        self.assertEqual(code, 200)
        listed = [s for s in json.loads(body)["secrets"] if s["name"] == "xacct"]
        self.assertEqual(len(listed), 1)
        self.assertNotIn("oauth2", json.dumps(listed))
        self.assertNotIn("token", json.dumps(listed).replace("X_REFRESH_TOKEN", "").replace("X_ACCESS_TOKEN", ""))


class Config(unittest.TestCase):
    VARS = {"CID": {"key": "CID"}, "SEC": {"key": "SEC"}, "RT": {"key": "RT"}, "AT": {"key": "AT"}}

    def meta(self, **oauth):
        cfg = {"token_url": "https://api.example.com/2/oauth2/token", "client_id": "CID",
               "client_secret": "SEC", "refresh_token": "RT", "access_token": "AT", **oauth}
        return {"name": "x", "allowed_hosts": ["api.example.com"], "oauth2": cfg,
                "vars": {v: {"field": "notes", **ref} for v, ref in self.VARS.items()}}

    def test_a_valid_setting_is_parsed_and_kept_private(self):
        name, entry = Broker._entry("X", self.meta())
        self.assertEqual(entry["_oauth2"]["client_auth"], "basic")
        self.assertEqual(entry["_oauth2"]["refresh_token"], "RT")
        self.assertNotIn("oauth2", entry)

    def test_bad_settings_make_the_credential_invalid(self):
        cases = {
            "host": self.meta(token_url="https://evil.example/token"),
            "scheme": self.meta(token_url="http://api.example.com/token"),
            "query": self.meta(token_url="https://api.example.com/token?x=1"),
            "unknown var": self.meta(refresh_token="NOPE"),
            "same var": self.meta(access_token="RT"),
            "no secret for basic": self.meta(client_secret=None),
            "auth": self.meta(client_auth="post"),
            "option": self.meta(grant_type="password"),
            "scope": self.meta(scope="a  b"),
            "scope quote": self.meta(scope='a"b'),
            "resource scheme": self.meta(resource="http://api.example.com/"),
            "resource fragment": self.meta(resource="https://api.example.com/#x"),
            "resource list": self.meta(resource=["https://a.example/"] * 6),
            "audience space": self.meta(audience="a b"),
            "auth_url scheme": self.meta(auth_url="ftp://example.com/auth"),
            "auth_url fragment": self.meta(auth_url="https://example.com/auth#x"),
        }
        split = self.meta()
        split["vars"]["AT"] = {"field": "other", "key": "AT"}
        cases["split fields"] = split
        unkeyed = self.meta()
        unkeyed["vars"]["RT"] = {"field": "password"}
        cases["not keyed"] = unkeyed
        nohosts = self.meta()
        nohosts["allowed_hosts"] = []
        cases["no hosts"] = nohosts
        for label, meta in cases.items():
            with self.subTest(label), self.assertRaises(ValueError):
                Broker._entry("X", meta)

    def test_the_optional_fields_are_parsed(self):
        _, entry = Broker._entry("X", self.meta(scope="a b:c", resource="https://api.example.com/",
                                                audience="urn:example:api", auth_url="https://example.com/authorize"))
        o2 = entry["_oauth2"]
        self.assertEqual((o2["scope"], o2["resource"], o2["audience"], o2["auth_url"]),
                         ("a b:c", "https://api.example.com/", "urn:example:api", "https://example.com/authorize"))
        self.assertEqual(oauth2.grant_form(o2), [("scope", "a b:c"), ("resource", "https://api.example.com/"),
                                                 ("audience", "urn:example:api")])

    def test_two_hosts_let_the_token_endpoint_differ_from_the_api(self):
        meta = self.meta(token_url="https://oauth2.googleapis.com/token")
        with self.assertRaises(ValueError):
            Broker._entry("X", meta)                    # premise: the token host must be allowed
        meta["allowed_hosts"] = ["www.googleapis.com", "oauth2.googleapis.com"]
        _, entry = Broker._entry("X", meta)
        self.assertEqual(entry["_oauth2"]["token_url"], "https://oauth2.googleapis.com/token")

    def test_a_public_client_may_leave_out_the_secret(self):
        _, entry = Broker._entry("X", self.meta(client_auth="body", client_secret=None))
        self.assertIsNone(entry["_oauth2"]["client_secret"])

    def test_the_editor_flags_turning_it_on_or_changing_it(self):
        off = {k: v for k, v in self.meta().items() if k != "oauth2"}
        on = self.meta()
        self.assertEqual(crededitor.widened(off, on), ["oauth2_changed"])
        moved = self.meta(token_url="https://api.example.com/other")
        self.assertEqual(crededitor.widened(on, moved), ["oauth2_changed"])
        self.assertEqual(crededitor.widened(on, on), [])
        self.assertEqual(crededitor.widened(on, off), [])


class Concurrency(unittest.TestCase):
    """Two releases racing on one credential spend the refresh token once (a rotating server revokes a reuse)."""

    def test_one_grant_for_two_racing_releases(self):
        store = {"v": json.dumps({"CID": CLIENT_ID, "SEC": CLIENT_SECRET, "RT": REFRESH0, "AT": ACCESS0})}
        started, release, calls = threading.Event(), threading.Event(), []

        class Backend:
            def get(self, item, field):
                return store["v"]

            def put(self, item, field, value, **kw):
                store["v"] = value

        class Reply:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self, n):
                return json.dumps({"access_token": f"S3CR3T-access-{len(calls)}-dd",
                                   "refresh_token": f"S3CR3T-refresh-{len(calls)}-ee", "expires_in": 7200}).encode()

        class Opener:
            def open(self, req, timeout):
                calls.append(req)
                started.set()
                release.wait(5)
                return Reply()

        _, sc = Broker._entry("X", Config().meta())
        results = []

        def use():
            env = {"X": "y"}
            for var, ref in sc["vars"].items():
                env[var] = json.loads(store["v"])[ref["key"]]
            refresher.ensure("x", sc, env, Backend(), Opener(), lambda *a, **k: None)
            results.append(env["AT"])

        refresher = oauth2.Refresher()
        a = threading.Thread(target=use)
        a.start()
        self.assertTrue(started.wait(5))
        b = threading.Thread(target=use)
        b.start()
        release.set()
        a.join(5)
        b.join(5)
        self.assertEqual(len(calls), 1)
        self.assertEqual(results, ["S3CR3T-access-1-dd", "S3CR3T-access-1-dd"])
        self.assertEqual(json.loads(store["v"])["RT"], "S3CR3T-refresh-1-ee")


class InternalVars(Base):
    """The client secret and refresh token are the broker's alone: an approved request can never carry them."""

    def request(self, header, mode="http"):
        return self.api("POST", "/v1/requests", {
            "mode": mode, "names": ["xacct"], "method": "POST", "url": f"http://127.0.0.1:{self.port}/token",
            "headers": {"Authorization": header, "Content-Type": "application/x-www-form-urlencoded"},
            "body": "grant_type=refresh_token&refresh_token={{X_REFRESH_TOKEN}}"})

    def test_a_request_naming_the_refresh_token_or_secret_is_refused(self):
        for header in ("Bearer {{X_ACCESS_TOKEN}}", "Basic {{X_CLIENT_SECRET}}"):
            with self.subTest(header):
                code, body = self.request(header)
                self.assertEqual(code, 400, body)
                self.assertIn("used only by the broker", body)
        self.assertEqual(self.tok.state["grants"], [])          # nothing reached the token endpoint
        self.assertEqual(self.notifier.sent, [])                # and nobody was asked to approve it

    def test_the_access_token_alone_is_accepted(self):
        r = self.post()                                         # positive control for the refusal above
        self.assertEqual(r["http"]["status"], 200)

    def test_env_mode_gets_neither_the_secret_nor_the_refresh_token(self):
        code, body = self.api("POST", "/v1/requests", {"mode": "env", "names": ["xacct"], "argv": ["true"]})
        self.assertEqual(code, 202, body)
        _, b = self.api("GET", f"/v1/requests/{json.loads(body)['id']}?wait=5")
        env = json.loads(b)["env"]
        self.assertEqual(env["X_ACCESS_TOKEN"], "S3CR3T-access-1-cccc")     # refreshed for the run
        self.assertEqual(env["X_CLIENT_ID"], CLIENT_ID)
        self.assertNotIn("X_CLIENT_SECRET", env)
        self.assertNotIn("X_REFRESH_TOKEN", env)
        self.assertNotIn(CLIENT_SECRET, b)
        self.assertNotIn("S3CR3T-refresh", b)

    def test_a_refresh_token_saved_meanwhile_is_kept(self):
        real = self.broker.oauth2._grant

        def grant_then_human_saves(*a, **k):
            out = real(*a, **k)
            stored = self.stored()
            stored["RT"] = "S3CR3T-human-new-signin"
            self.broker.backend.put("X", "notes", json.dumps(stored), create=False)
            return out
        self.broker.oauth2._grant = grant_then_human_saves
        r = self.post()
        self.assertEqual(r["error"], "release failed: " + errclass.OAUTH2)   # the old sign-in's token is unused
        self.assertEqual(self.tok.state["api"], [])
        stored = self.stored()
        self.assertEqual((stored["RT"], stored["AT"]), ("S3CR3T-human-new-signin", ACCESS0))
        self.assertEqual(len(self.events("oauth2_rotation_superseded")), 1)

    def test_broker_only_values_are_masked_if_the_api_echoes_them(self):
        TokenServer.echo = True
        self.addCleanup(setattr, TokenServer, "echo", False)
        r = self.post()
        self.assertEqual(r["http"]["status"], 200)
        body = r["http"]["body"]
        self.assertIn('"echo":', body)                          # premise: the API did echo something
        self.assertNotIn(CLIENT_SECRET, body)
        self.assertNotIn("S3CR3T-refresh", body)
        self.assertNotIn(REFRESH0, body)


class Storable(unittest.TestCase):
    def test_only_printable_ascii_tokens_are_stored(self):
        self.assertTrue(oauth2._storable("S3CR3T-abc.DEF_123~+/="))
        for bad in ("S3CR3T-line\nbreak", "S3CR3T-tab\there", "S3CR3T-nul\x00x", "S3CR3T-\u00e9t\u00e9", "", 5):
            with self.subTest(repr(bad)):
                self.assertFalse(oauth2._storable(bad))


if __name__ == "__main__":
    unittest.main()
