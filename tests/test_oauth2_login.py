"""OAuth 2.0 sign-in on the approval page (`asb request-credential NAME --kind oauth2`, oauth2login.py).

The agent sends only the non-secret setup; the human enters the client id and secret on the approval page and signs
in at the provider; the broker exchanges the code with its PKCE verifier and stores the tokens. These tests play the
provider: they read the authorization URL off the page, check the PKCE challenge at the token endpoint, and send the
"browser" back to the broker's callback."""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import base64
import hashlib
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import test_credential_request as cr  # noqa: E402  (module import only: no test re-collection)
from secret_broker import oauth2login  # noqa: E402

CID = "CANARY-client-id-5e1"
CSEC = "CANARY-client-secret-77a"
LEAK = "CANARY-provider-leak-d40"
CANARIES = (CSEC, "CANARY-refresh", "CANARY-access", LEAK)
SCOPE = "tweet.read tweet.write offline.access"
PURPOSE = "post to the team's account"


class Provider(BaseHTTPRequestHandler):
    """The provider's token endpoint (POST /token), its API (GET /api) and its discovery document. Codes are issued
    by the test (see OAuthBase.authorize) and bound to the PKCE challenge, client and redirect URI."""

    def log_message(self, *a):
        pass

    def _reply(self, code, obj):
        raw = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        st = self.server.state
        if self.path == "/.well-known/openid-configuration":
            base = f"http://127.0.0.1:{self.server.server_address[1]}"
            return self._reply(200, {"issuer": st.get("issuer", base), "authorization_endpoint": base + "/authorize",
                                     "token_endpoint": base + "/token",
                                     "code_challenge_methods_supported": st.get("methods", ["S256"])})
        st["api"].append(self.headers.get("Authorization"))
        self._reply(200, {"ok": True, "echo": st.get("echo", [])})     # a careless API that repeats values

    def do_POST(self):
        st = self.server.state
        pairs = urllib.parse.parse_qsl(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        form = dict(pairs)
        st["grants"].append({"form": form, "pairs": pairs, "auth": self.headers.get("Authorization")})
        if st.get("refuse"):
            return self._reply(400, {"error": "invalid_grant", "error_description": LEAK})
        if form.get("grant_type") == "refresh_token":
            n = len(st["grants"])
            return self._reply(200, {"access_token": f"CANARY-access-r{n}", "refresh_token": f"CANARY-refresh-r{n}",
                                     "expires_in": 3600})
        code = st["codes"].pop(form.get("code"), None)
        if code is None:
            return self._reply(400, {"error": "invalid_grant"})
        verifier = form.get("code_verifier", "")
        digest = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        if digest != code["challenge"] or form.get("redirect_uri") != code["redirect_uri"]:
            return self._reply(400, {"error": "invalid_grant"})
        n = len(st["grants"])
        reply = {"token_type": "bearer", "expires_in": 7200, "access_token": f"CANARY-access-{n}"}
        if not st.get("no_refresh"):
            reply["refresh_token"] = f"CANARY-refresh-{n}"
        self._reply(200, reply)


class OAuthBase(cr.H):
    def setUp(self):
        super().setUp()
        self.prov = ThreadingHTTPServer(("127.0.0.1", 0), Provider)
        self.prov.state = {"grants": [], "codes": {}, "api": []}
        threading.Thread(target=self.prov.serve_forever, daemon=True).start()
        self.purl = f"http://127.0.0.1:{self.prov.server_address[1]}"
        self.callback = "https://secrets.example" + oauth2login.CALLBACK_PATH

    def tearDown(self):
        super().tearDown()
        self.prov.shutdown()
        self.prov.server_close()

    def ask_oauth(self, name="newx", expect=202, hosts=(), **setup):
        o2 = {"auth_url": self.purl + "/authorize", "token_url": self.purl + "/token", "scope": SCOPE, **setup}
        body = {"mode": "credential", "names": [name], "kind": "oauth2", "purpose": PURPOSE, "hosts": list(hosts),
                "oauth2": {k: v for k, v in o2.items() if v is not None}}
        code, text = self.api("POST", "/v1/requests", body)
        self.assertEqual(code, expect, text)
        return json.loads(text)

    def start(self, rid, client_id=CID, client_secret=CSEC):
        status, page, _ = self.post("/credential", {"id": rid, "decision": "signin", "csrf": self.csrf(),
                                                    "client_id": client_id, "client_secret": client_secret})
        return status, page

    def auth_link(self, page):
        m = re.search(r"<a class='btn approve' href='([^']+)'", page)
        self.assertIsNotNone(m, page)
        return m.group(1).replace("&amp;", "&")

    def authorize(self, url):
        """The provider: the human signs in and approves; returns the callback query the browser is sent to."""
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        code = "code-" + secrets.token_hex(8)
        self.prov.state["codes"][code] = {"challenge": q["code_challenge"], "redirect_uri": q["redirect_uri"]}
        return q, urllib.parse.urlencode({"code": code, "state": q["state"]})

    def back(self, query, user="alice"):
        return self.get(oauth2login.CALLBACK_PATH + "?" + query, user)

    def sign_in(self, rid, **kw):
        status, page = self.start(rid, **kw)
        self.assertEqual(status, 200, page)
        q, back = self.authorize(self.auth_link(page))
        return q, self.back(back)

    def everything(self):
        with open(self.audit) as f:
            audit = f.read()
        return "\n".join(str(x) for x in self.seen) + audit

    def assert_no_leak(self):
        text = self.everything()
        self.assertIn("oauth2", text)                   # premise: the pages and the log were collected
        for c in CANARIES:
            self.assertNotIn(c, text)


class SignIn(OAuthBase):
    def test_request_sign_in_and_store_then_use_without_a_refresh(self):
        r = self.ask_oauth(client_id=CID)
        self.assertEqual(r["status"], "pending")
        _, dash, _ = self.get("/")
        self.assertIn("Review and sign in", dash)
        self.assertNotIn("type=password name=", dash)
        status, form, _ = self.get(f"/credential/{r['id']}")
        self.assertEqual(status, 200)
        self.assertIn("name=client_secret", form)
        self.assertIn("type=password name=client_secret", form)
        self.assertIn(f"value='{CID}'", form)                       # the agent's suggestion, for the human to check
        self.assertIn(self.callback, form)                          # the redirect URI to register
        status, page = self.start(r["id"])
        self.assertEqual(status, 200, page)
        self.assertNotIn(CSEC, page)
        q, back = self.authorize(self.auth_link(page))
        self.assertEqual((q["response_type"], q["client_id"], q["redirect_uri"], q["scope"],
                          q["code_challenge_method"]), ("code", CID, self.callback, SCOPE, "S256"))
        self.assertGreaterEqual(len(q["state"]), 40)
        status, done, _ = self.back(back)
        self.assertEqual(status, 200, done)
        self.assertIn("Signed in and stored", done)
        grant = self.prov.state["grants"][-1]
        self.assertEqual(grant["form"]["grant_type"], "authorization_code")
        self.assertEqual(grant["form"]["redirect_uri"], self.callback)
        self.assertGreaterEqual(len(grant["form"]["code_verifier"]), 43)
        self.assertEqual(grant["auth"], "Basic " + base64.b64encode(f"{CID}:{CSEC}".encode()).decode())
        res = self.result(r["id"])
        self.assertEqual(res["status"], "approved")
        self.assertEqual(res["stored"]["name"], "newx")
        n = len(self.prov.state["grants"])
        stored = json.loads(self.broker.backend.get("newx", "notes"))
        self.assertEqual(stored, {"NEWX_CLIENT_ID": CID, "NEWX_CLIENT_SECRET": CSEC,
                                  "NEWX_REFRESH_TOKEN": f"CANARY-refresh-{n}", "NEWX_ACCESS_TOKEN": f"CANARY-access-{n}"})
        sc = self.broker.cfg["secrets"]["newx"]
        self.assertEqual(sc["_oauth2"]["scope"], SCOPE)
        self.assertEqual(sc["_oauth2"]["auth_url"], self.purl + "/authorize")
        self.assertEqual(sc["allowed_hosts"], [f"127.0.0.1:{self.prov.server_address[1]}"])
        self.assertEqual(sc["approval"], "prompt")
        # the agent uses the access token; it is fresh, so no refresh grant is spent
        out = self.http_api("newx", "NEWX_ACCESS_TOKEN")
        self.assertEqual(out["http"]["status"], 200)
        self.assertEqual(self.prov.state["api"], [f"Bearer CANARY-access-{n}"])
        self.assertEqual(len(self.prov.state["grants"]), n)
        self.assertEqual([e["event"] for e in self.events("stored")], ["stored"])
        self.assert_no_leak()

    def http_api(self, name, var):
        code, text = self.api("POST", "/v1/requests", {
            "mode": "http", "names": [name], "method": "GET", "url": self.purl + "/api",
            "headers": {"Authorization": "Bearer {{" + var + "}}"}})
        self.assertEqual(code, 202, text)
        rid = json.loads(text)["id"]
        status, _, _ = self.post("/decide", {"id": rid, "decision": "approve", "csrf": self.csrf()})
        self.assertEqual(status, 303)
        self.settle(rid)
        return self.result(rid)

    def test_a_wrong_state_is_refused_and_the_right_one_still_works(self):
        r = self.ask_oauth()
        status, page = self.start(r["id"])
        q, back = self.authorize(self.auth_link(page))
        forged = back.replace(q["state"], q["state"][:-4] + "AAAA")
        status, body, _ = self.back(forged)
        self.assertEqual(status, 400)
        self.assertIn("Sign-in not accepted", body)
        self.assertEqual(self.prov.state["grants"], [])             # the code was never exchanged
        self.assertNotIn("newx", self.broker.cfg["secrets"])
        self.assertEqual([e["reason"] for e in self.events("oauth2_signin_refused")], ["state"])
        status, body, _ = self.back(back)                           # positive control: the real state works
        self.assertEqual(status, 200, body)
        self.assertIn("newx", self.broker.cfg["secrets"])

    def test_a_state_is_used_once(self):
        r = self.ask_oauth()
        q, (status, _, _) = self.sign_in(r["id"])
        self.assertEqual(status, 200)
        self.prov.state["codes"]["again"] = {"challenge": q["code_challenge"], "redirect_uri": q["redirect_uri"]}
        status, body, _ = self.back(urllib.parse.urlencode({"code": "again", "state": q["state"]}))
        self.assertEqual(status, 400)
        self.assertIn("Sign-in not accepted", body)
        self.assertEqual(len(self.prov.state["grants"]), 1)

    def test_no_state_and_no_flow_are_refused(self):
        for query in ("code=abc", "code=abc&state=", "state=nope&code=abc", ""):
            with self.subTest(query):
                status, body, _ = self.back(query)
                self.assertEqual(status, 400)
                self.assertIn("Sign-in not accepted", body)
        self.assertEqual(self.prov.state["grants"], [])

    def test_the_provider_refusing_stores_nothing_and_echoes_nothing(self):
        r = self.ask_oauth()
        status, page = self.start(r["id"])
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.auth_link(page)).query))
        status, body, _ = self.back(urllib.parse.urlencode({"error": "access_denied", "error_description": LEAK,
                                                            "state": q["state"]}))
        self.assertEqual(status, 400)
        self.assertIn("Not signed in", body)
        self.assertEqual(self.prov.state["grants"], [])
        self.assertEqual([(e["reason"], e["error"]) for e in self.events("oauth2_signin_refused")],
                         [("provider", "access_denied")])
        self.assertEqual(self.broker._by_id[r["id"]].status, "pending")    # the human may start again
        self.assert_no_leak()

    def test_a_refused_exchange_stores_nothing_and_logs_only_the_code(self):
        self.prov.state["refuse"] = True
        r = self.ask_oauth()
        _, (status, body, _) = self.sign_in(r["id"])
        self.assertEqual(status, 502)
        self.assertIn("Sign-in failed", body)
        self.assertEqual(len(self.prov.state["grants"]), 1)          # premise: the exchange was tried
        self.assertNotIn("newx", self.broker.cfg["secrets"])
        self.assertEqual([(e["status"], e["error"]) for e in self.events("oauth2_signin_failed")],
                         [(400, "invalid_grant")])
        self.assertEqual(self.broker._by_id[r["id"]].status, "pending")
        self.assert_no_leak()

    def test_a_reply_without_a_refresh_token_is_refused(self):
        self.prov.state["no_refresh"] = True
        r = self.ask_oauth()
        _, (status, _, _) = self.sign_in(r["id"])
        self.assertEqual(status, 502)
        self.assertEqual([e["error"] for e in self.events("oauth2_signin_failed")], ["no_refresh_token"])
        self.assertNotIn("newx", self.broker.cfg["secrets"])

    def test_basic_auth_needs_a_secret_and_nothing_starts_without_one(self):
        r = self.ask_oauth()
        status, page = self.start(r["id"], client_secret="")
        self.assertEqual(status, 422)
        self.assertIn("enter the client secret", page)
        self.assertNotIn("code_challenge", page)
        with self.broker.oauth2_flows._lock:
            self.assertEqual(self.broker.oauth2_flows._flows, {})
        status, page = self.start(r["id"], client_id="")
        self.assertEqual(status, 422)
        self.assertIn("enter the client ID", page)
        self.assertNotIn(CSEC, page)                                 # the secret is never put back on the page

    def test_a_public_client_signs_in_without_a_secret(self):
        r = self.ask_oauth(client_auth="body")
        _, (status, _, _) = self.sign_in(r["id"], client_secret="")
        self.assertEqual(status, 200)
        grant = self.prov.state["grants"][-1]
        self.assertIsNone(grant["auth"])
        self.assertEqual(grant["form"]["client_id"], CID)
        self.assertNotIn("client_secret", grant["form"])
        stored = json.loads(self.broker.backend.get("newx", "notes"))
        self.assertNotIn("NEWX_CLIENT_SECRET", stored)
        self.assertIsNone(self.broker.cfg["secrets"]["newx"]["_oauth2"]["client_secret"])

    def test_resource_and_audience_go_to_the_provider_and_into_the_setting(self):
        r = self.ask_oauth(resource=["https://api.example.com/", "https://files.example.com/"],
                           audience="https://api.example.com/")
        status, page = self.start(r["id"])
        self.assertEqual(status, 200, page)
        link = self.auth_link(page)
        q, back = self.authorize(link)
        status, _, _ = self.back(back)
        self.assertEqual(status, 200)
        self.assertEqual(q["audience"], "https://api.example.com/")
        both = ["https://api.example.com/", "https://files.example.com/"]
        self.assertEqual(urllib.parse.parse_qs(urllib.parse.urlsplit(link).query)["resource"], both)
        grant = self.prov.state["grants"][-1]
        self.assertEqual([v for k, v in grant["pairs"] if k == "resource"], both)     # repeated, RFC 8707
        grant = grant["form"]
        self.assertEqual(grant.get("audience"), "https://api.example.com/")
        o2 = self.broker.cfg["secrets"]["newx"]["_oauth2"]
        self.assertEqual(o2["resource"], ["https://api.example.com/", "https://files.example.com/"])
        self.assertEqual(o2["audience"], "https://api.example.com/")

    def test_the_form_cannot_approve_it_without_a_sign_in(self):
        r = self.ask_oauth()
        status, _, hdr = self.post("/credential", {"id": r["id"], "decision": "approve", "csrf": self.csrf(),
                                                   "token": "x" * 20, "name": "newx", "hosts": "127.0.0.1"})
        self.assertEqual(status, 303)
        self.assertIn("note=stale", hdr["Location"])
        self.assertEqual(self.broker._by_id[r["id"]].status, "pending")
        final, secret, errs, _ = self.broker._credential_check(self.broker._by_id[r["id"]], {})
        self.assertEqual(errs, ["sign in on the approval page"])
        code, done = self.broker.decide_via("dashboard", r["id"], "approve", "alice")
        self.assertIsNone(done)
        self.assertEqual(code, 400)

    def test_sign_in_needs_the_csrf_token(self):
        r = self.ask_oauth()
        status, _, _ = self.post("/credential", {"id": r["id"], "decision": "signin", "client_id": CID,
                                                 "client_secret": CSEC})
        self.assertEqual(status, 403)
        with self.broker.oauth2_flows._lock:
            self.assertEqual(self.broker.oauth2_flows._flows, {})

    def test_deny_works_and_a_late_callback_stores_nothing(self):
        r = self.ask_oauth()
        status, page = self.start(r["id"])
        q, back = self.authorize(self.auth_link(page))
        status, body, _ = self.post("/credential", {"id": r["id"], "decision": "deny", "csrf": self.csrf()})
        self.assertEqual(status, 200, body)
        with self.broker.oauth2_flows._lock:
            self.assertEqual(self.broker.oauth2_flows._flows, {})   # the entered secret went with the deny
        status, body, _ = self.back(back)
        self.assertEqual(status, 400)
        self.assertIn("Sign-in not accepted", body)
        self.assertNotIn("newx", self.broker.cfg["secrets"])
        self.assertEqual(self.prov.state["grants"], [])

    def test_a_request_that_expired_during_the_sign_in_spends_no_code(self):
        r = self.ask_oauth()
        status, page = self.start(r["id"])
        q, back = self.authorize(self.auth_link(page))
        self.broker._by_id[r["id"]].expires = time.time() - 1
        status, body, _ = self.back(back)
        self.assertIn(status, (400, 410))       # the expiry may already have dropped the flow
        self.assertEqual(self.prov.state["grants"], [])             # the code was never exchanged
        self.assertNotIn("newx", self.broker.cfg["secrets"])

    def test_a_revoked_client_spends_no_code(self):
        r = self.ask_oauth()
        status, page = self.start(r["id"])
        q, back = self.authorize(self.auth_link(page))
        cid = self.broker._by_id[r["id"]].client["id"]
        real = self.broker.clients.is_active
        self.broker.clients.is_active = lambda c: c != cid and real(c)
        self.addCleanup(setattr, self.broker.clients, "is_active", real)
        status, body, _ = self.back(back)
        self.assertEqual(status, 410)
        self.assertEqual(self.prov.state["grants"], [])

    def test_a_name_taken_during_the_sign_in_spends_no_code(self):
        r = self.ask_oauth()
        status, page = self.start(r["id"])
        q, back = self.authorize(self.auth_link(page))
        self.broker.backend._data["newx"] = {"token": "other-value-123456", "broker": json.dumps(
            {"name": "other", "allowed_hosts": ["127.0.0.1"], "vars": {"OTHER_TOKEN": {"field": "token"}}})}
        self.broker._catalog_at = 0.0
        self.broker._refresh_if(0)
        self.assertIn("other", self.broker.cfg["secrets"])          # premise: its item is newx
        status, body, _ = self.back(back)
        self.assertEqual(status, 409)
        self.assertEqual(self.prov.state["grants"], [])
        self.assertEqual(self.broker.backend.get("newx", "token"), "other-value-123456")

    def test_the_first_use_after_sign_in_masks_every_value(self):
        r = self.ask_oauth()
        _, (status, _, _) = self.sign_in(r["id"])
        self.assertEqual(status, 200)
        stored = json.loads(self.broker.backend.get("newx", "notes"))
        self.prov.state["echo"] = [stored["NEWX_CLIENT_SECRET"], stored["NEWX_REFRESH_TOKEN"],
                                   stored["NEWX_ACCESS_TOKEN"]]
        out = self.http_api("newx", "NEWX_ACCESS_TOKEN")
        self.assertEqual(out["http"]["status"], 200)
        text = json.dumps(out)
        self.assertIn("echo", text)                                 # premise: the reply came back
        for v in self.prov.state["echo"]:
            self.assertNotIn(v, text)

    def test_the_new_page_links_the_stored_credential_and_is_styled(self):
        r = self.ask_oauth()
        status, form, _ = self.get(f"/credential/{r['id']}")
        self.assertIn(".o2 dd{", form)
        _, (status, body, _) = self.sign_in(r["id"])
        self.assertEqual(status, 200)
        self.assertIn("href='/credentials/newx'", body)

    def test_the_prompt_and_the_card_say_sign_in(self):
        from secret_broker import credreq, prompt
        r = self.ask_oauth()
        req = self.broker._by_id[r["id"]]
        self.assertIn("Sign in", prompt.code_line(req))
        self.assertNotIn("you type the value", prompt.code_line(req))
        card = credreq.card_actions_html(req)
        self.assertIn("sign in at the provider", card)
        self.assertNotIn("press Store", card)


class Refused(OAuthBase):
    """What an agent's request may not carry, refused before anyone is asked."""

    def test_secrets_and_tokens_are_refused_in_the_request(self):
        for extra in ({"client_secret": CSEC}, {"refresh_token": "CANARY-refresh-x"},
                      {"access_token": "CANARY-access-x"}, {"code": "abc"}, {"code_verifier": "v" * 50},
                      {"redirect_uri": "https://evil.example/cb"}):
            with self.subTest(next(iter(extra))):
                r = self.ask_oauth(expect=400, **extra)
                self.assertIn("never a secret or a token", r["error"])
        for top in ({"secret": CSEC}, {"token": "CANARY-access-x"}, {"value": CSEC}):
            with self.subTest(next(iter(top))):
                code, text = self.api("POST", "/v1/requests", {
                    "mode": "credential", "names": ["newx"], "kind": "oauth2", "purpose": PURPOSE,
                    "oauth2": {"auth_url": self.purl + "/a", "token_url": self.purl + "/token"}, **top})
                self.assertEqual(code, 400, text)
        self.assertEqual(self.notifier.sent, [])
        self.assertEqual(self.broker.pending(), [])
        r = self.ask_oauth()                                    # positive control: the clean request is accepted
        self.assertEqual(r["status"], "pending")

    def test_bad_setups_are_refused(self):
        cases = {
            "token http public": {"token_url": "http://api.example.com/token"},
            "auth fragment": {"auth_url": "https://example.com/auth#x"},
            "no token": {"token_url": None},
            "scope": {"scope": "a  b"},
            "client_auth": {"client_auth": "jwt"},
            "loopback host": {},
            "auth sets redirect_uri": {"auth_url": "https://idp.example.com/auth?redirect_uri=https://evil.example/cb"},
            "auth sets response_type": {"auth_url": "https://idp.example.com/auth?prompt=x&Response_Type=token"},
            "auth sets encoded state": {"auth_url": "https://idp.example.com/auth?st%61te=x"},
            "auth backslash": {"auth_url": "https://evil.example\\@idp.example.com/auth"},
            "auth port": {"auth_url": "https://idp.example.com:99999/auth"},
            "auth underscore host": {"auth_url": "https://id_p.example.com/auth"},
            "auth unknown param": {"auth_url": "https://idp.example.com/auth?include_granted_scopes=true"},
            "auth array name": {"auth_url": "https://idp.example.com/auth?redirect_uri[]=https://evil.example/"},
            "auth semicolon": {"auth_url": "https://idp.example.com/auth?prompt=consent;redirect_uri=x"},
            "auth repeated": {"auth_url": "https://idp.example.com/auth?prompt=a&prompt=b"},
            "auth link-local": {"auth_url": "http://169.254.169.254/auth"},
            "auth unspecified": {"auth_url": "http://0.0.0.0/auth"},
            "auth v6 link-local": {"auth_url": "http://[fe80::1]/auth"},
            "auth v6 unspecified": {"auth_url": "http://[::]/auth"},
            "auth mapped link-local": {"auth_url": "http://[::ffff:169.254.169.254]/auth"},
            "auth port 0": {"auth_url": "https://idp.example.com:0/auth"},
            "auth legacy ip": {"auth_url": "https://2130706433/auth"},
            "auth short ip": {"auth_url": "https://127.1/auth"},
            "auth empty user": {"auth_url": "https://@idp.example.com/auth"},
            "token bidi": {"token_url": "https://evil.example/\u202enekot/moc.elgoog"},
            "token crlf": {"token_url": "https://idp.example.com/tok\r\nen"},
            "token empty user": {"token_url": "https://@idp.example.com/token"},
            "token backslash": {"token_url": "https://evil.example\\@idp.example.com/token"},
            "token port": {"token_url": "https://idp.example.com:99999/token"},
            "token port 0": {"token_url": "https://idp.example.com:0/token"},
            "token legacy ip": {"token_url": "https://2130706433/token"},
            "token query": {"token_url": "https://idp.example.com/token?x=1"},
            "token link-local": {"token_url": "http://169.254.169.254/token"},
            "name new": {"name": "new"},
        }
        for label, setup in cases.items():
            with self.subTest(label):
                hosts = (["localhost"] if label == "loopback host" else
                         ["idp.example.com"] if label == "token port" else [])
                name = setup.pop("name", "newx")
                self.ask_oauth(name=name, expect=400, hosts=hosts, **setup)
        self.assertEqual(self.notifier.sent, [])

    def test_an_auth_url_query_of_other_parameters_is_kept(self):
        r = self.ask_oauth(auth_url=self.purl + "/authorize?access_type=offline&prompt=consent")
        status, page = self.start(r["id"])
        self.assertEqual(status, 200, page)
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.auth_link(page)).query)
        self.assertEqual((q["access_type"], q["prompt"], q["redirect_uri"]), (["offline"], ["consent"], [self.callback]))

    def test_an_existing_name_is_refused_with_the_sign_in_again_hint(self):
        r = self.ask_oauth(name="svc", expect=400)
        self.assertIn("Sign in again", r["error"])

    def test_a_vault_item_another_credential_uses_is_refused_before_the_sign_in(self):
        self.broker.backend._data["Taken"] = {"token": "other-value-123456", "broker": json.dumps(
            {"name": "other", "allowed_hosts": ["127.0.0.1"], "vars": {"OTHER_TOKEN": {"field": "token"}}})}
        self.broker._catalog_at = 0.0
        self.broker._refresh_if(0)
        r = self.ask_oauth(name="taken", expect=400)        # credential "other" keeps its value in item "Taken"
        self.assertIn("vault item", r["error"])
        self.assertEqual(self.notifier.sent, [])

    def test_the_token_port_is_allowed_when_its_host_is_listed_on_another_port(self):
        r = self.ask_oauth(hosts=["idp.example.com:443"], token_url="https://idp.example.com:8443/token",
                           auth_url="https://idp.example.com/auth")
        self.assertEqual(self.broker._by_id[r["id"]].spec["hosts"], ["idp.example.com:443", "idp.example.com:8443"])
        r = self.ask_oauth(name="newy", hosts=["10.0.0.5"], token_url="http://10.0.0.5:8080/token",
                           auth_url="https://idp.example.com/auth")
        self.assertEqual(self.broker._by_id[r["id"]].spec["hosts"], ["10.0.0.5", "10.0.0.5:8080"])

    def test_a_bare_name_allows_the_token_port_already(self):
        r = self.ask_oauth(name="newz", hosts=["idp.example.com"], token_url="https://idp.example.com:8443/token",
                           auth_url="https://idp.example.com/auth")
        self.assertEqual(self.broker._by_id[r["id"]].spec["hosts"], ["idp.example.com"])   # any port of a name

    def test_a_bare_ip_host_and_the_token_port_sign_in_end_to_end(self):
        r = self.ask_oauth(hosts=["127.0.0.1"])
        port = self.prov.server_address[1]
        self.assertEqual(self.broker._by_id[r["id"]].spec["hosts"], ["127.0.0.1", f"127.0.0.1:{port}"])
        _, (status, body, _) = self.sign_in(r["id"])
        self.assertEqual(status, 200, body)

    def test_the_token_host_is_added_to_the_api_hosts(self):
        r = self.ask_oauth(hosts=["www.googleapis.com"], token_url="https://oauth2.googleapis.com/token",
                           auth_url="https://accounts.google.com/o/oauth2/v2/auth")
        sp = self.broker._by_id[r["id"]].spec
        self.assertEqual(sp["hosts"], ["oauth2.googleapis.com", "www.googleapis.com"])
        self.assertEqual(sp["vars"]["access_token"], "NEWX_ACCESS_TOKEN")


class SignInAgain(OAuthBase):
    def make(self):
        r = self.ask_oauth()
        _, (status, _, _) = self.sign_in(r["id"])
        self.assertEqual(status, 200)
        return json.loads(self.broker.backend.get("newx", "notes"))

    def test_sign_in_again_replaces_the_tokens_and_saves_new_scopes(self):
        before = self.make()
        status, page, _ = self.get("/credentials/newx")
        self.assertEqual(status, 200)
        self.assertIn("/credentials/newx/signin", page)
        status, page, _ = self.get("/credentials/newx/signin")
        self.assertEqual(status, 200)
        self.assertIn("name=client_secret", page)
        self.assertIn(f"value='{SCOPE}'", page)
        self.assertNotIn(CID, page)                              # stored values are never put on the page
        status, page, _ = self.post("/credentials/newx/signin", {
            "csrf": self.csrf(), "auth_url": self.purl + "/authorize", "scope": SCOPE + " users.read",
            "client_id": "", "client_secret": ""})
        self.assertEqual(status, 200, page)
        q, back = self.authorize(self.auth_link(page))
        self.assertEqual((q["client_id"], q["scope"]), (CID, SCOPE + " users.read"))
        status, body, _ = self.back(back)
        self.assertEqual(status, 200, body)
        self.assertIn("Signed in again", body)
        n = len(self.prov.state["grants"])
        after = json.loads(self.broker.backend.get("newx", "notes"))
        self.assertEqual(after["NEWX_REFRESH_TOKEN"], f"CANARY-refresh-{n}")
        self.assertEqual(after["NEWX_ACCESS_TOKEN"], f"CANARY-access-{n}")
        self.assertEqual((after["NEWX_CLIENT_ID"], after["NEWX_CLIENT_SECRET"]), (CID, CSEC))
        self.assertNotEqual(after["NEWX_REFRESH_TOKEN"], before["NEWX_REFRESH_TOKEN"])
        self.assertEqual(self.prov.state["grants"][-1]["auth"],
                         "Basic " + base64.b64encode(f"{CID}:{CSEC}".encode()).decode())   # the stored secret
        self.assertEqual(json.loads(self.broker.backend.get("newx", "previous_value")), before)
        self.assertEqual(self.broker.cfg["secrets"]["newx"]["_oauth2"]["scope"], SCOPE + " users.read")
        self.assertEqual([e["again"] for e in self.events("oauth2_signed_in")], [True])
        self.assert_no_leak()

    def test_a_new_secret_replaces_the_stored_one(self):
        self.make()
        status, page, _ = self.post("/credentials/newx/signin", {
            "csrf": self.csrf(), "auth_url": self.purl + "/authorize", "scope": SCOPE,
            "client_secret": "CANARY-client-secret-new"})
        q, back = self.authorize(self.auth_link(page))
        status, _, _ = self.back(back)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(self.broker.backend.get("newx", "notes"))["NEWX_CLIENT_SECRET"],
                         "CANARY-client-secret-new")

    def again(self, name="newx", **form):
        return self.post(f"/credentials/{name}/signin", {
            "csrf": self.csrf(), "auth_url": self.purl + "/authorize", "scope": SCOPE, **form})

    def test_only_the_latest_sign_in_again_is_open(self):
        self.make()
        _, first, _ = self.again(client_secret="CANARY-client-secret-one")
        _, second, _ = self.again()
        _, back1 = self.authorize(self.auth_link(first))
        _, back2 = self.authorize(self.auth_link(second))
        status, _, _ = self.back(back1)
        self.assertEqual(status, 400)                       # superseded: its entered secret is gone
        status, _, _ = self.back(back2)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(self.broker.backend.get("newx", "notes"))["NEWX_CLIENT_SECRET"], CSEC)

    def test_deleting_the_credential_drops_its_open_sign_in(self):
        self.make()
        status, page, _ = self.again(client_secret="CANARY-client-secret-new")
        self.assertEqual(status, 200, page)
        self.assertEqual(self.broker.delete_credential("newx", "newx", "alice")["status"], "deleted")
        with self.broker.oauth2_flows._lock:
            self.assertEqual(self.broker.oauth2_flows._flows, {})

    def test_sign_in_again_needs_an_approve_base_url(self):
        self.make()
        self.broker.cfg["approve_base_url"] = None
        self.addCleanup(self.broker.cfg.__setitem__, "approve_base_url", "https://secrets.example")
        status, page, _ = self.again()
        self.assertEqual(status, 422, page)
        self.assertIn("no approve_base_url", page)
        with self.broker.oauth2_flows._lock:
            self.assertEqual(self.broker.oauth2_flows._flows, {})

    def hand_written(self):
        """A credential written by hand: the client id in a plain field, the secret a key of another field, the
        tokens keys of `notes`."""
        self.broker.backend._data["Hand"] = {
            "id": CID, "auth": json.dumps({"HAND_SECRET": CSEC}),
            "notes": json.dumps({"HAND_RT": "CANARY-refresh-old", "HAND_AT": "CANARY-access-old"}),
            "broker": json.dumps({"name": "hand", "allowed_hosts": [f"127.0.0.1:{self.prov.server_address[1]}"],
                                  "vars": {"HAND_ID": {"field": "id"},
                                           "HAND_SECRET": {"field": "auth", "key": "HAND_SECRET"},
                                           "HAND_RT": {"field": "notes", "key": "HAND_RT"},
                                           "HAND_AT": {"field": "notes", "key": "HAND_AT"}},
                                  "oauth2": {"token_url": self.purl + "/token", "client_id": "HAND_ID",
                                             "client_secret": "HAND_SECRET", "refresh_token": "HAND_RT",
                                             "access_token": "HAND_AT"}})}
        self.broker._catalog_at = 0.0
        self.broker._refresh_if(0)
        self.assertIn("hand", self.broker.cfg["secrets"])

    def test_sign_in_again_on_a_hand_written_credential_keeps_each_value_in_its_field(self):
        self.hand_written()
        status, page, _ = self.again("hand")
        self.assertEqual(status, 200, page)
        q, back = self.authorize(self.auth_link(page))
        self.assertEqual(q["client_id"], CID)               # read from the plain field
        status, body, _ = self.back(back)
        self.assertEqual(status, 200, body)
        self.assertEqual(self.prov.state["grants"][-1]["auth"],
                         "Basic " + base64.b64encode(f"{CID}:{CSEC}".encode()).decode())
        n = len(self.prov.state["grants"])
        self.assertEqual(json.loads(self.broker.backend.get("Hand", "notes")),
                         {"HAND_RT": f"CANARY-refresh-{n}", "HAND_AT": f"CANARY-access-{n}"})
        # a new client id and secret go to their own fields, not into notes
        status, page, _ = self.again("hand", client_id="new-client-id-1",
                                     client_secret="CANARY-client-secret-new")
        _, back = self.authorize(self.auth_link(page))
        status, body, _ = self.back(back)
        self.assertEqual(status, 200, body)
        n = len(self.prov.state["grants"])
        self.assertEqual(self.broker.backend.get("Hand", "id"), "new-client-id-1")
        self.assertEqual(json.loads(self.broker.backend.get("Hand", "auth")),
                         {"HAND_SECRET": "CANARY-client-secret-new"})
        self.assertEqual(json.loads(self.broker.backend.get("Hand", "notes")),
                         {"HAND_RT": f"CANARY-refresh-{n}", "HAND_AT": f"CANARY-access-{n}"})
        self.assertEqual(json.loads(self.broker.backend.get("Hand", "previous_value")),
                         {"HAND_RT": f"CANARY-refresh-{n - 1}", "HAND_AT": f"CANARY-access-{n - 1}"})

    def test_sign_in_again_needs_the_csrf_token_and_an_oauth2_credential(self):
        self.make()
        status, _, _ = self.post("/credentials/newx/signin", {"auth_url": self.purl + "/authorize"})
        self.assertEqual(status, 403)
        status, _, _ = self.get("/credentials/svc/signin")
        self.assertEqual(status, 404)
        with self.broker.oauth2_flows._lock:
            self.assertEqual(self.broker.oauth2_flows._flows, {})


class Flows(unittest.TestCase):
    def test_a_flow_is_one_use_per_user_and_expires(self):
        now = [1000.0]
        f = oauth2login.Flows(clock=lambda: now[0])
        state, challenge = f.start(user="alice", target=("request", "r1"))
        self.assertIsNone(f.take(state, "mallory"))               # another user's
        flow = f.take(state, "alice")
        self.assertEqual(flow["target"], ("request", "r1"))
        digest = base64.urlsafe_b64encode(hashlib.sha256(flow["verifier"].encode()).digest()).rstrip(b"=").decode()
        self.assertEqual(digest, challenge)                       # S256
        self.assertIsNone(f.take(state, "alice"))                 # used once
        state, _ = f.start(user="alice", target=("request", "r2"))
        now[0] += oauth2login.FLOW_TTL_S + 1
        self.assertIsNone(f.take(state, "alice"))                 # expired
        state, _ = f.start(user="alice", target=("request", "r3"))
        self.assertIsNotNone(f.take(state, "alice"))              # positive control: a fresh one works

    def test_a_bounded_number_of_open_flows(self):
        f = oauth2login.Flows()
        states = [f.start(user="alice", target=("request", str(i)))[0] for i in range(oauth2login.MAX_FLOWS + 2)]
        self.assertEqual(len(f._flows), oauth2login.MAX_FLOWS)
        self.assertIsNone(f.take(states[0], "alice"))
        self.assertIsNotNone(f.take(states[-1], "alice"))

    def test_the_authorization_url_keeps_a_query_and_adds_pkce(self):
        url = oauth2login.authorize_url("https://idp.example/auth?prompt=consent", "cid", "https://b/cb",
                                        {"scope": "a b", "resource": ["https://r1/", "https://r2/"]}, "st", "ch")
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)
        self.assertEqual(q["prompt"], ["consent"])
        self.assertEqual(q["resource"], ["https://r1/", "https://r2/"])
        self.assertEqual((q["code_challenge"], q["code_challenge_method"], q["state"], q["scope"]),
                         (["ch"], ["S256"], ["st"], ["a b"]))


class Urls(unittest.TestCase):
    def test_http_is_for_a_lan_address_and_loopback_only_under_test(self):
        from secret_broker import destguard, oauth2refresh
        was = destguard.test_loopback_allowed()
        self.addCleanup(destguard.allow_loopback_for_tests, was)
        for on in (True, False):
            destguard.allow_loopback_for_tests(on)
            with self.subTest(loopback=on):
                for url in ("http://10.0.0.5/a", "http://192.168.1.2:8080/a", "http://[fd00::1]/a",
                            "https://idp.example.com/a", "https://idp.example.com:8443/a"):
                    oauth2refresh.plain_url(url, "x")
                for url in ("http://127.0.0.1/a", "http://[::1]/a"):
                    if on:
                        oauth2refresh.plain_url(url, "x")
                    else:
                        self.assertRaises(ValueError, oauth2refresh.plain_url, url, "x")
                for url in ("http://169.254.169.254/a", "http://0.0.0.0/a", "http://224.0.0.1/a",
                            "http://[fe80::1]/a", "http://idp.example.com/a", "https://0x7f.1/a"):
                    self.assertRaises(ValueError, oauth2refresh.plain_url, url, "x")


class Cli(OAuthBase):
    """`asb request-credential NAME --kind oauth2`: the CLI sends the setup only and prints the name."""
    ttl = 30

    def run_cli(self, *args, human=None, timeout=60):
        env = {"PATH": os.environ["PATH"], "HOME": self.dir, "SECRET_BROKER_URL": self.base,
               "SECRET_BROKER_KEY": cr.KEY}
        p = subprocess.Popen([cr.CLI, *args], env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True)
        if human is not None:
            end = time.time() + 20
            while time.time() < end and not self.broker.pending():
                time.sleep(0.05)
            ids = self.pending_ids()
            if ids:
                human(ids[0])
        try:
            out, err = p.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            p.kill()
            out, err = p.communicate()
        self.seen.extend([out, err])
        return p.returncode, out, err

    def human(self, rid):
        _, (status, body, _) = self.sign_in(rid)
        self.assertEqual(status, 200, body)

    def test_request_with_endpoints_prints_the_name_only(self):
        rc, out, err = self.run_cli(
            "request-credential", "clix", "--kind", "oauth2", "--for", PURPOSE, "--auth-url", self.purl + "/authorize",
            "--token-url", self.purl + "/token", "--scope", SCOPE, "--client-id", CID, human=self.human)
        self.assertEqual(rc, 0, err)
        self.assertEqual(out.strip(), "stored: clix")
        self.assertIn("sign in on the approval page", err)
        self.assertIn("clix", self.broker.cfg["secrets"])
        self.assert_no_leak()

    def test_issuer_discovery_fills_the_endpoints(self):
        rc, out, err = self.run_cli("request-credential", "clix", "--kind", "oauth2", "--for", PURPOSE,
                                    "--issuer", self.purl, "--scope", "openid", human=self.human)
        self.assertEqual(rc, 0, err)
        sc = self.broker.cfg["secrets"]["clix"]
        self.assertEqual(sc["_oauth2"]["token_url"], self.purl + "/token")
        self.assertEqual(sc["_oauth2"]["auth_url"], self.purl + "/authorize")

    def test_discovery_must_name_the_same_issuer_and_offer_s256(self):
        for state, why in (({"issuer": "https://evil.example"}, "issuer differs"),
                           ({"methods": ["plain"]}, "S256")):
            with self.subTest(why):
                self.prov.state.update(state)
                rc, _, err = self.run_cli("request-credential", "clix", "--kind", "oauth2", "--for", PURPOSE,
                                          "--issuer", self.purl)
                self.assertEqual(rc, 2, err)
                self.assertIn(why, err)
                self.prov.state.pop("issuer", None)
                self.prov.state.pop("methods", None)
        self.assertEqual(self.broker.pending(), [])

    def test_usage_errors(self):
        cases = [(("--issuer", self.purl + "/realm?x=1"), "--issuer must be an https URL without a query"),
                 (("--auth-url", "https://@idp.example.com/a", "--token-url", self.purl + "/token"),
                  "--auth-url must be an https URL"),
                 (("--auth-url", "http://[127.0.0.1]/a", "--token-url", self.purl + "/token"),
                  "--auth-url must be an https URL"),
                 (("--client-secret", CSEC), "unexpected argument '--client-secret'"),
                 (("--auth-url", self.purl + "/a"), "needs --auth-url and --token-url, or --issuer"),
                 (("--issuer", "http://idp.example.com"), "--issuer must be an https URL"),
                 (("--issuer", self.purl, "--replace"), "takes no --replace"),
                 (("--issuer", self.purl, "--mode", "env"), "takes no --replace, --ws or --mode")]
        for extra, msg in cases:
            with self.subTest(extra[0]):
                rc, _, err = self.run_cli("request-credential", "clix", "--kind", "oauth2", "--for", PURPOSE, *extra)
                self.assertEqual(rc, 2, err)
                self.assertIn(msg, err)
                self.assertNotIn(CSEC, err)
        rc, _, err = self.run_cli("request-credential", "clix", "--kind", "token", "--for", PURPOSE,
                                  "--host", "a.example.com", "--scope", "x")
        self.assertEqual(rc, 2)
        self.assertIn("--scope applies to --kind oauth2", err)
        self.assertEqual(self.broker.pending(), [])


if __name__ == "__main__":
    unittest.main()
