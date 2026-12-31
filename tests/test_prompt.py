"""The approval prompt's four facts (credential, description, risk, machine), the remembered "Allow for" duration,
and the notification's "Allow N min" button (design v2).

The button's grant is the one the broker put on the notification: a token channel can never pick the kind or the
minutes, and it can never make one where none was offered."""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import json
import os
import sys
import tempfile
import time
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import test_e2e as t  # noqa: E402  (module import only)
from test_webpush import AUTH, EP, P256DH, Sender, make_store  # noqa: E402
from test_approver_http import P, Base as ApproverBase  # noqa: E402
from secret_broker import prompt, webpush  # noqa: E402


def R(mode, spec, names=("svc",), summary=None, risk="medium", client=None, peer="10.0.0.20", peer_name=None):
    return types.SimpleNamespace(mode=mode, spec=spec, names=list(names), summary=summary,
                                 risk={"level": risk} if risk else None, peer=peer, peer_name=peer_name,
                                 client=client or {"id": "c1", "name": "sheridan-dev-box"})


class Lines(unittest.TestCase):
    def test_http(self):
        self.assertEqual(prompt.code_line(R("http", {"method": "GET", "url": "https://authentik.lan/api/v3/x?t=SEK"})),
                         "Read authentik: /api/v3/x")
        self.assertEqual(prompt.code_line(R("http", {"method": "POST", "url": "https://komodo.lan/write",
                                                     "body": json.dumps({"type": "UpdateStack"})})),
                         "Send POST to komodo: /write (type=`UpdateStack`)")
        self.assertEqual(prompt.code_line(R("http", {"method": "POST", "url": "https://k.lan/w",
                                                     "body": json.dumps({"op": "safe`now"})})), "Send POST to k: /w")
        self.assertEqual(prompt.code_line(R("http", {"method": "DELETE", "url": "https://hs.lan/api/devices/v"})),
                         "Delete /api/devices/v on hs")

    def test_exec_sudo_env(self):
        self.assertEqual(prompt.code_line(R("exec", {"host": "10.0.1.175", "user": "ryan", "port": 22,
                                                     "command": "uptime", "machine": "frigate"})),
                         "Run `uptime` on frigate (10.0.1.175) as ryan")
        self.assertEqual(prompt.code_line(R("exec", {"host": "h", "user": "u", "port": 22, "script": {
            "text": "a\nb\nc\n", "interpreter": "/bin/bash"}})), "Run a bash script (3 lines) on h as u")
        self.assertEqual(prompt.code_line(R("sudo", {"argv": ["systemctl", "restart", "frigate"]}), "box"),
                         "Run `systemctl restart frigate` as root on box")
        self.assertEqual(prompt.code_line(R("env", {"argv": ["sh", "/tmp/x/rerecord.sh"],
                                                    "script_paths": ["/tmp/x/rerecord.sh"]}, names=["or"])),
                         "Give or to a script: rerecord.sh")

    def test_model_text_only_where_the_kind_may_show_it(self):
        f = prompt.facts(R("http", {"method": "GET", "url": "https://a.lan/x"}, summary="Lists the users."))
        self.assertEqual((f["description"], f["ai"]), ("Lists the users.", True))
        f = prompt.facts(R("sudo", {"argv": ["id"]}, summary="Totally harmless."))
        self.assertEqual((f["description"], f["ai"]), ("Run `id` as root on sheridan-dev-box", False))

    def test_machine(self):
        self.assertEqual(prompt.machine_of(R("http", {}, peer_name="devbox")), "sheridan-dev-box (devbox)")
        self.assertEqual(prompt.machine_of(R("http", {}, peer_name="Sheridan-Dev-Box")), "sheridan-dev-box")
        self.assertEqual(prompt.machine_of(R("http", {}, peer_name="dev-box")), "sheridan-dev-box")    # contained
        nameless = {"id": "c-0a0b0c0d", "name": ""}    # no client name: the machine list's name, else the address
        self.assertEqual(prompt.machine_of(R("http", {}, client=nameless, peer_name="devbox")), "devbox")
        self.assertEqual(prompt.machine_of(R("http", {}, client=nameless)), "10.0.0.20")

    def test_clipping(self):
        self.assertEqual(prompt.clip_middle("openrouter-nightstand-voice", 18), "openrout…and-voice")
        self.assertEqual(prompt.cut_words("Restart the homespeak container and show logs", 30),
                         "Restart the homespeak…")
        self.assertEqual(prompt.credential_label(["a", "b", "c"]), "a + 2 more")
        self.assertTrue(prompt.push_title({"credential": "x" * 60, "risk": "high"}).endswith(" · ⚠︎ High risk"))
        self.assertLessEqual(len(prompt.push_title({"credential": "x" * 60, "risk": "high"})), prompt.TITLE_MAX)
        self.assertEqual(prompt.fmt_minutes(60), "1 hr")


class Prefs(unittest.TestCase):
    def test_remember_and_fall_back(self):
        path = os.path.join(tempfile.mkdtemp(), "approver_prefs.json")
        p = prompt.GrantPrefs(path)
        self.assertEqual(p.minutes("alice", [5, 15, 30, 60]), 30)
        p.remember("alice", 60)
        self.assertEqual(prompt.GrantPrefs(path).minutes("alice", [5, 15, 30, 60]), 60)
        self.assertEqual(p.minutes("alice", [5, 15]), 15)          # no longer offered: the nearest to 30
        self.assertEqual(p.minutes("bob", [5, 15, 30, 60]), 30)
        with open(path, "w") as f:
            f.write("{junk")
        self.assertEqual(prompt.GrantPrefs(path).minutes("alice"), 30)
        self.assertEqual(prompt.GrantPrefs(None).minutes("alice"), 30)


class Notified(t.Dashboard):

    def setUp(self):
        super().setUp()
        self.sender = Sender()
        self.store = make_store(self.sender)
        self.broker.push = self.store
        self.store.add("alice", EP, P256DH, AUTH)
        self.broker.notifier = webpush.WebPushNotifier(self.store)

    def pushed(self, n=1):
        _fast.wait_until(lambda: len(self.sender.calls) >= n, 5, "the push")
        return json.loads(self.sender.calls[n - 1]["data"])

    def pd(self, body):
        import urllib.request
        h = {"X-authentik-username": "alice", "Content-Type": "application/json", "X-Requested-With": "asb",
             "Origin": self.broker.cfg["approve_base_url"].rstrip("/")}
        try:
            r = urllib.request.urlopen(urllib.request.Request(
                self.abase + "/push/decide", data=json.dumps(body).encode(), headers=h, method="POST"), timeout=10)
            return r.status
        except urllib.error.HTTPError as e:
            return e.code

    def test_the_button_makes_exactly_the_offered_grant(self):
        rid = self.ask()
        d = self.pushed()
        self.assertEqual(d["actions"], ["deny", "grant", "approve"])   # approve: for a service worker before 17
        self.assertEqual(d["grant_label"], "Allow for 30 min")
        self.assertEqual(d["title"], "svc · Low risk")
        self.assertTrue(d["body"].startswith("AI: "))         # the model's text is marked next to the buttons
        self.assertEqual(self.pd({"rid": rid, "token": d["token"], "decision": "grant"}), 200)
        g = self.events("grant_created")[0]
        self.assertEqual((g["grant_kind"], g["grant_minutes"], g["channel"]), ("risk", 30, "push"))
        self.assertEqual(self.broker.grant_prefs.minutes("alice", self.broker.grant_durations()), 30)

    def test_the_policy_ceiling_bounds_the_button_like_approve(self):
        self.broker.notifier = webpush.WebPushNotifier(self.store, webpush.parse_actions(
            {"actions": {"approve_max_risk": "none"}}))
        rid = self.ask()
        d = self.pushed()
        self.assertEqual(d["actions"], ["deny"])
        self.assertEqual(self.pd({"rid": rid, "token": d["token"], "decision": "grant"}), 403)
        self.assertEqual(self.events("grant_created"), [])

    def test_the_last_duration_leads_the_next_button(self):
        self.broker.grant_prefs.remember("alice", 60)
        self.ask()
        self.assertEqual(self.pushed()["grant_label"], "Allow for 1 hr")

    def test_a_token_cannot_grant_where_none_was_offered(self):
        rid = self.ask()
        d = self.pushed()
        self.broker._by_id[rid].notify_grant = None
        self.assertEqual(self.pd({"rid": rid, "token": d["token"], "decision": "grant"}), 403)
        self.assertEqual(self.broker._by_id[rid].status, "pending")      # refused without spending the token
        self.assertEqual(self.pd({"rid": rid, "token": d["token"], "decision": "approve"}), 200)
        self.assertEqual(self.events("grant_created"), [])

    def test_a_grant_no_longer_allowed_is_refused_without_spending_the_token(self):
        rid = self.ask()
        d = self.pushed()
        self.broker.grants_cfg["durations"] = [15]          # 30 was offered; it is no longer allowed
        self.assertEqual(self.pd({"rid": rid, "token": d["token"], "decision": "grant"}), 409)
        self.assertEqual(self.broker._by_id[rid].status, "pending")
        self.assertEqual(self.events("decision_refused")[-1]["reason"], "grant no longer allowed")
        self.assertEqual(self.pd({"rid": rid, "token": d["token"], "decision": "approve"}), 200)
        self.assertEqual(self.events("grant_created"), [])

    def test_approve_once_makes_no_grant(self):
        rid = self.ask()
        d = self.pushed()
        self.assertEqual(self.pd({"rid": rid, "token": d["token"], "decision": "approve", "grant_minutes": 60}), 200)
        self.assertEqual(self.events("grant_created"), [])

    def test_a_dashboard_grant_is_remembered(self):
        rid = self.ask()
        self.pushed()
        self.decide(rid, "approve_grant_risk_client_60")
        self.assertEqual(self.events("grant_created")[0]["grant_minutes"], 60)
        self.assertEqual(self.broker.grant_prefs.minutes("alice", self.broker.grant_durations()), 60)


class Enrolled(t.Dashboard):
    def test_an_enrolled_client_gets_the_grant_button(self):
        sender = Sender()
        store = make_store(sender)
        self.broker.push = store
        store.add("alice", EP, P256DH, AUTH)
        self.broker.notifier = webpush.WebPushNotifier(store)
        self.ask()
        _fast.wait_until(lambda: sender.calls, 5, "the push")
        d = json.loads(sender.calls[0]["data"])
        self.assertEqual(d["actions"], ["deny", "grant", "approve"])   # approve: for a service worker before 17
        self.assertIn("grant_label", d)


class App(ApproverBase):

    def test_level_3_carries_the_prompt(self):
        self.broker.grant_prefs.remember("alice", 15)
        rid = self.ask()
        code, _, got = self.app("GET", P + "/pending?api=4")
        item = next(r for r in got["requests"] if r["id"] == rid)
        self.assertEqual(item["prompt"]["credential"], "svc")
        self.assertEqual(item["prompt"]["risk"], "low")
        self.assertEqual(item["prompt"]["machine"], "test-agent")
        self.assertTrue(item["prompt"]["ai"])
        self.assertEqual(item["default_minutes"], 15)
        self.assertEqual(item["default_grant"], "grant:risk:15")
        code, _, got = self.app("GET", P + "/pending?api=2")
        self.assertNotIn("prompt", next(r for r in got["requests"] if r["id"] == rid))


for _cls in (Notified, Enrolled):      # reuse the Dashboard harness, not its tests
    for _n in dir(t.Dashboard):
        if _n.startswith("test") and _n not in vars(_cls):
            setattr(_cls, _n, None)


if __name__ == "__main__":
    unittest.main()
