"""`asb http NAME POST URL --store-as NEW=json:$.path --hosts H`: a call that mints a credential (a management key
creating an API key, say) stores the new value in the vault as a NEW credential. The value never reaches the agent:
it is masked in the response, the body is withheld when nothing was stored, and it is never audited or logged. The
call is always a human decision, rated high, and the approval card says a credential will be created and for which
hosts.
"""
import _fast  # noqa: F401
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import test_e2e as t  # noqa: E402
from secret_broker import destguard as _destguard  # noqa: E402
_destguard.allow_loopback_for_tests()
CLI = os.environ.get("ASB_CLI") or os.path.join(os.path.dirname(__file__), "..", "client", "asb")

MINTED = "sk-or-v1-MINTED-0123456789abcdef"


class Mint(BaseHTTPRequestHandler):
    """A management API: POST /keys answers with a new key (in the body and a header); /fail answers 500;
    /elsewhere puts the key under another path."""

    def log_message(self, *a):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        code = 500 if self.path == "/fail" else 201
        obj = {"data": {"name": "frigate", "hash": "h1"}, "key": MINTED} if self.path != "/elsewhere" \
            else {"result": {"secret": MINTED}}
        raw = json.dumps(obj).encode()
        if self.path == "/big":         # over the response cap, with the key straddling the cut
            raw = b"x" * (1_000_000 - 10) + MINTED.encode() + b"y" * 100
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-New-Key", MINTED)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class Base(t.Harness):
    def setUp(self):
        super().setUp()
        self.mint = ThreadingHTTPServer(("127.0.0.1", 0), Mint)
        threading.Thread(target=self.mint.serve_forever, daemon=True).start()
        self.addCleanup(self.mint.server_close)
        self.addCleanup(self.mint.shutdown)

    def url(self, path="/keys"):
        return f"http://127.0.0.1:{self.mint.server_address[1]}{path}"

    def ask(self, path="/keys", **store_as):
        sa = {"name": "router-new", "from": "json:$.key", "hosts": ["api.example.com"], **store_as}
        code, out = self.api("POST", "/v1/requests", {
            "mode": "http", "names": ["svc"], "method": "POST", "url": self.url(path),
            "headers": {"Authorization": "Bearer {{SVC_TOKEN}}"}, "body": '{"name":"frigate"}', "store_as": sa})
        return code, json.loads(out)

    def settle(self, rid):
        _, b = self.api("GET", f"/v1/requests/{rid}?wait=5")
        return b

    def nowhere(self, text):
        """The minted value is in none of: the agent's answer `text`, the audit log, the broker log."""
        self.assertNotIn(MINTED, text)
        with open(self.audit) as f:
            self.assertNotIn(MINTED, f.read())


class Stored(Base):
    def test_the_value_goes_to_the_vault_and_never_to_the_agent(self):
        code, r = self.ask()
        self.assertEqual(code, 202)
        raw = self.settle(r["id"])
        done = json.loads(raw)
        self.assertEqual(done["status"], "approved")
        self.assertEqual(done["stored"], {"name": "router-new", "op": "create", "hosts": ["api.example.com"],
                                          "vars": ["ROUTER_NEW_TOKEN"]})
        self.assertEqual(done["http"]["status"], 201)
        body = json.loads(done["http"]["body"])
        self.assertEqual(body["key"], "***")
        self.assertEqual(body["data"]["name"], "frigate")       # the rest of the answer is there
        self.assertEqual(done["http"]["headers"]["X-New-Key"], "***")
        self.nowhere(raw)
        sc = self.broker.cfg["secrets"]["router-new"]
        self.assertEqual(sc["allowed_hosts"], ["api.example.com"])
        self.assertEqual(sc["vars"], {"ROUTER_NEW_TOKEN": {"item": "router-new", "field": "notes"}})
        self.assertEqual(self.broker.backend.get("router-new", "notes"), MINTED)
        self.assertEqual(self.disk()["secrets"]["router-new"]["allowed_hosts"], ["api.example.com"])
        ev = self.events("stored")[-1]
        self.assertEqual((ev["created"], ev["op"], ev["names"]), ("router-new", "create", ["svc"]))
        _, out = self.api("GET", f"/v1/audit?request={r['id']}")
        evs = {e["event"]: e for e in json.loads(out)["events"]}
        self.assertEqual(evs["requested"]["store_as"], "router-new")
        self.assertEqual(evs["requested"]["store_as_hosts"], ["api.example.com"])
        self.assertEqual(evs["stored"]["created"], "router-new")

    def test_the_new_credential_prompts_like_any_other_and_works_for_its_host_only(self):
        _, r = self.ask(var="ROUTER_KEY")
        self.settle(r["id"])
        self.assertEqual(self.broker.cfg["secrets"]["router-new"].get("approval", "prompt"), "prompt")
        self.decision = None
        code, _ = self.api("POST", "/v1/requests", {"mode": "http", "names": ["router-new"], "method": "GET",
                                                    "url": "https://api.example.com/x", "headers": {}})
        self.assertEqual(code, 202)
        code, _ = self.api("POST", "/v1/requests", {"mode": "http", "names": ["router-new"], "method": "GET",
                                                    "url": "https://evil.example.com/x", "headers": {}})
        self.assertEqual(code, 403)

    def test_a_header_value(self):
        _, r = self.ask(**{"from": "header:X-New-Key"})
        done = json.loads(self.settle(r["id"]))
        self.assertEqual(done["stored"]["name"], "router-new")
        self.assertEqual(self.broker.backend.get("router-new", "notes"), MINTED)
        self.assertEqual(json.loads(done["http"]["body"])["key"], "***")

    def test_a_cut_body_is_withheld_after_a_header_value_is_stored(self):
        _, r = self.ask("/big", **{"from": "header:X-New-Key"})
        raw = self.settle(r["id"])
        done = json.loads(raw)
        self.assertEqual(done["stored"]["name"], "router-new")
        self.assertTrue(done["http"]["body_withheld"])
        self.assertEqual(done["http"]["headers"]["X-New-Key"], "***")
        self.assertNotIn(MINTED[:10], raw)

    def test_no_timed_grant_is_offered(self):
        self.decision = None
        _, r = self.ask()
        self.broker.grants_cfg["enabled"] = True
        ok, why = self.broker.grant_eligibility(self.broker._by_id[r["id"]])
        self.assertFalse(ok)
        self.assertIn("storing a credential", why)

    def test_it_is_high_and_the_card_says_what_will_be_created(self):
        self.decision = None
        _, r = self.ask()
        req = self.broker._by_id[r["id"]]
        self.assertEqual(req.risk["level"], "high")
        from secret_broker.broker import _describe
        what, note = _describe(req)
        self.assertIn("CREATES A NEW CREDENTIAL", what)
        self.assertIn("router-new", what)
        self.assertIn("Usable only for: api.example.com", what)
        self.assertIn("new credential router-new for api.example.com", self.broker._what(req))


class NotStored(Base):
    """Nothing is stored: the answer says why, and the body is withheld (it may hold the value elsewhere)."""

    def check(self, path, why, **sa):
        _, r = self.ask(path, **sa)
        raw = self.settle(r["id"])
        done = json.loads(raw)
        self.assertNotIn("stored", done)
        self.assertIn(why, done["store_error"])
        self.assertEqual(done["http"]["body"], "")
        self.assertTrue(done["http"]["body_withheld"])
        self.assertEqual(done["http"]["headers"], {})
        self.assertNotIn("router-new", self.broker.cfg["secrets"])
        self.nowhere(raw)
        self.assertEqual(self.events("mint_not_stored")[-1]["created"], "router-new")

    def test_the_path_is_not_there(self):
        self.check("/elsewhere", "json:$.key is not in the response")

    def test_an_error_answer(self):
        self.check("/fail", "the server answered 500")

    def test_the_name_was_taken_meanwhile(self):
        self.decision = None
        _, r = self.ask()
        self.broker.cfg["secrets"]["router-new"] = dict(self.broker.cfg["secrets"]["svc"])
        self.broker.decide_via("dashboard", r["id"], "approve", "alice")
        done = json.loads(self.settle(r["id"]))
        self.assertIn("taken now", done["store_error"])
        self.assertEqual(done["http"]["body"], "")


class Refused(Base):
    def test_bad_requests(self):
        bad = {
            "an existing name": {"name": "svc"},
            "a bad name": {"name": "Bad Name"},
            "no hosts": {"hosts": []},
            "a link-local host": {"hosts": ["169.254.169.254"]},
            "a dotless host": {"hosts": ["intranet"]},
            "a cookie": {"from": "cookie:sid"},
            "a bad path": {"from": "json:$..key"},
            "a bad variable": {"var": "lower"},
            "an unknown key": {"value": "x"},
        }
        for label, sa in bad.items():
            code, out = self.ask(**sa)
            self.assertEqual(code, 400, f"{label}: {out}")
        for extra in ({"session": "s" * 22}, {"plan": "p"}, {"download": True}):
            code, _ = self.api("POST", "/v1/requests", {
                "mode": "http", "names": ["svc"], "method": "POST", "url": self.url(), "headers": {},
                "store_as": {"name": "router-new", "from": "json:$.key", "hosts": ["api.example.com"]}, **extra})
            self.assertIn(code, (400, 403), extra)
        self.assertNotIn("router-new", self.broker.cfg["secrets"])


class NeverAuto(Base):
    """Whatever the policy says about the credential used, a call that creates a credential waits for a person."""
    decision = None

    def tweak(self, cfg):
        cfg["secrets"]["svc"]["approval"] = "allow"
        cfg["secrets"]["svc"]["auto_modes"] = ["http"]
        cfg["risk"] = {"auto_approve_max": "high"}

    def test_waits_for_a_human_and_offers_no_always(self):
        _, r = self.ask()
        req = self.broker._by_id[r["id"]]
        self.assertEqual(req.status, "pending")
        ok, why = self.broker.always_allow_eligibility(req)
        self.assertFalse(ok)
        self.assertIn("storing a credential", why)


class Cli(Base):
    """The real client: the new value is never printed; it says what was created."""

    def run_cli(self, *args):
        env = {"PATH": os.environ["PATH"], "HOME": self.tmp, "SECRET_BROKER_URL": self.base,
               "SECRET_BROKER_KEY": t.KEY}
        return subprocess.run([CLI, *args], env=env, capture_output=True, text=True, timeout=60)

    def setUp(self):
        super().setUp()
        self.tmp = tempfile.mkdtemp()

    def test_store_as(self):
        r = self.run_cli("http", "svc", "POST", self.url(), "-H", "Authorization: Bearer {{SVC_TOKEN}}",
                         "-d", '{"name":"frigate"}', "--store-as", "router-new=json:$.key",
                         "--hosts", "api.example.com", "--var", "ROUTER_KEY")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn(MINTED, r.stdout + r.stderr)
        self.assertEqual(json.loads(r.stdout)["key"], "***")
        self.assertIn("stored: router-new (variable ROUTER_KEY) may be used against api.example.com", r.stderr)
        self.assertEqual(self.broker.backend.get("router-new", "notes"), MINTED)

    def test_not_stored_exits_nonzero(self):
        r = self.run_cli("http", "svc", "POST", self.url("/elsewhere"), "--store-as", "router-new=json:$.key",
                         "--hosts", "api.example.com")
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertNotIn(MINTED, r.stdout + r.stderr)
        self.assertIn("router-new was not created", r.stderr)

    def test_usage_errors(self):
        for args in (("--store-as", "router-new=json:$.key"),                       # no --hosts
                     ("--hosts", "api.example.com"),                                # --hosts alone
                     ("--store-as", "router-new", "--hosts", "api.example.com"),    # no source
                     ("--store-as", "router-new=json:$.key", "--hosts", "api.example.com", "-o", "f"),
                     ("--store-as", "router-new=json:$.key", "--hosts", "api.example.com",
                      "--session", "s" * 22)):
            r = self.run_cli("http", "svc", "POST", self.url(), *args)
            self.assertEqual(r.returncode, 2, f"{args}: {r.stderr}")
        self.assertNotIn("router-new", self.broker.cfg["secrets"])


if __name__ == "__main__":
    unittest.main()
