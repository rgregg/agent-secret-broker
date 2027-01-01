"""Time-boxed grants: "Approve for N minutes"."""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import base64
import html
import json
import re
import os
import sys
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock

from cryptography.hazmat.primitives.asymmetric import ed25519

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from secret_broker import approver_api, destguard as _destguard  # noqa: E402
_destguard.allow_loopback_for_tests()   # test stubs live on 127.0.0.1; no config key does this
from secret_broker import grants as grants_mod  # noqa: E402
from secret_broker.clients import ANY  # noqa: E402
from secret_broker import sshkey  # noqa: E402
from secret_broker.backends import FileBackend  # noqa: E402
from secret_broker.broker import Broker  # noqa: E402
from secret_broker.notify import FakeNotifier  # noqa: E402
from test_e2e import KEY, Harness, _Stub, req  # noqa: E402
from test_ssh import _openssh, userauth_blob  # noqa: E402

H = {"X-authentik-username": "alice"}


class Base(Harness):
    decision = None
    ttl = 600
    grants_cfg = None
    risk = "low"

    def tweak(self, cfg):
        if self.grants_cfg is not None:
            cfg["timed_grants"] = self.grants_cfg
        pem = _openssh(ed25519.Ed25519PrivateKey.generate())
        cfg["_vault"] = {"Deploykey": {"private_key": pem}}
        cfg["secrets"]["deploy"] = {
            "vars": {"DEPLOY_SSH_KEY": {"item": "Deploykey", "field": "private_key"}},
            "allowed_hosts": [], "ssh": True,
            "ssh_public_key": sshkey.public_line(sshkey.load_private(pem))}
        vault_other = {"Other": {"token": "other-secret"}}
        cfg["_vault"].update(vault_other)
        cfg["secrets"]["other"] = {"vars": {"OTHER_TOKEN": {"item": "Other", "field": "token"}},
                                   "allowed_hosts": ["127.0.0.1"]}

    def setUp(self):
        super().setUp()
        self.broker.summarizer = _Stub("Reads things", self.risk)
        self.offset = 0
        real = time.time
        p = mock.patch("time.time", lambda: real() + self.offset)
        p.start()
        self.addCleanup(p.stop)

    def get(self, path="/", user="alice"):
        return req(self.abase + path, headers={"X-authentik-username": user})

    def decide(self, rid, decision, csrf="ok", user="alice", extra=None, form_extra=None):
        form = {"id": rid, "decision": decision, **(form_extra or {})}
        if csrf is not None:
            form["csrf"] = self.broker.csrf_token(user) if csrf == "ok" else csrf
        hdr = {"X-authentik-username": user, **(extra or {})}

        class NoFollow(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        op = urllib.request.build_opener(NoFollow)
        try:
            r = op.open(urllib.request.Request(
                self.abase + "/decide", data=urllib.parse.urlencode(form).encode(),
                headers=hdr, method="POST"), timeout=10)
            return r.status, r.headers.get("Location"), r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.headers.get("Location"), e.read().decode()

    def result(self, rid):
        _, b = self.api("GET", f"/v1/requests/{rid}?wait=5")
        return json.loads(b)

    def http(self, names=("svc",), path="/x", method="GET"):
        url = f"http://127.0.0.1:{self.up.server_address[1]}{path}"
        _, body = self.api("POST", "/v1/requests", {
            "mode": "http", "names": list(names), "method": method, "url": url,
            "headers": {**({"Authorization": "Bearer {{SVC_TOKEN}}"} if "svc" in names else {}),
                        **({"X-Other": "{{OTHER_TOKEN}}"} if "other" in names else {})}})
        return json.loads(body)["id"]

    def sign(self):
        _, body = self.api("POST", "/v1/requests", {
            "mode": "ssh_sign", "names": ["deploy"], "flags": 0,
            "data_b64": base64.b64encode(userauth_blob()).decode()})
        return json.loads(body)["id"]

    def pending_id(self):
        return next(r.id for r in self.broker._by_id.values() if r.status == "pending")

    def approve(self, rid, decision="approve_grant_risk_client_15", via="dashboard", kind=None):
        extra = {"grant_kind": kind} if kind else {}
        if via == "link":
            nonce = self.broker._by_id[rid].nonce
            r = urllib.request.Request(
                self.abase + f"/a/{nonce}", headers=H, method="POST",
                data=urllib.parse.urlencode({"decision": decision, **extra}).encode())
            try:
                return urllib.request.urlopen(r, timeout=10).status
            except urllib.error.HTTPError as e:
                return e.code
        return self.decide(rid, decision, form_extra=extra)[0]

    def grant_it(self, names=("svc",), minutes=15, method="GET", kind="any"):
        """Approve a request with a timed grant (`minutes` "always": an Always) from the card's own button. The
        default is `any` (everything with these credentials), the one that covers the other requests these tests
        send; `kind` "risk" is "up to this rating"."""
        rid = self.http(names, method=method)
        self.assertEqual(self.decide(rid, f"approve_grant_{kind}_client_{minutes}")[1],
                         "/?note=" + ("always" if minutes == "always" else "grant"))
        self.broker._by_id[rid].done.wait(10)
        return rid

    def old_grant(self, kind, rid, minutes=15, **fields):
        """A grant of an older kind (exact, ceiling, host), as a broker from before 2026-12-30 made it from `rid`."""
        r = self.broker._by_id[rid]
        v = self.broker.grant_view(r)
        return self.broker.grants.add(r.names, minutes, kind, v["family"], "alice", "dashboard", rid,
                                      client=r.client["id"], target=v["target"], origin=v["family"], **fields)

    def auto(self, rid):
        return self.result(rid)

    def status_of(self, rid):
        return self.broker._by_id[rid].status


class Creation(Base):
    def test_dashboard_menu_creates_grant_and_audits(self):
        rid = self.grant_it()
        g = self.broker.active_grants()
        self.assertEqual([x["secrets"] for x in g], [["svc"]])
        self.assertEqual(g[0]["created_by"], "alice")
        self.assertEqual(g[0]["minutes"], 15)
        ev = self.events("grant_created")[0]
        self.assertEqual((ev["id"], ev["grant_minutes"], ev["created_by"], ev["channel"]),
                         (rid, 15, "alice", "dashboard"))
        self.assertIn("expires_at", ev)
        self.assertEqual(self.events("decided")[0]["grant_minutes"], 15)
        self.assertEqual(self.events("approved")[0]["via"], "user")

    def test_a_timed_grant_never_replaces_an_always_or_a_higher_ceiling(self):
        self.grant_it(minutes="always", kind="risk")                     # Always, up to low
        self.broker.summarizer = _Stub("x", "medium")                    # above it: asks
        self.grant_it(minutes=15, kind="risk")                           # timed, up to medium
        self.broker.summarizer = _Stub("x", "low")
        self.grant_it(names=("svc", "other"), minutes=15, kind="risk")   # (another set: the premise of the count)
        mine = [g for g in self.broker.active_grants() if g["secrets"] == ["svc"]]
        self.assertEqual(sorted((g["max_risk"], g["expires_at"] is None) for g in mine),
                         [("low", True), ("medium", False)])            # both kept, side by side
        timed = next(g for g in mine if g["expires_at"] is not None)
        self.broker.revoke_grant(timed["id"], "alice")
        rid = self.http(path="/after")
        self.assertEqual(self.result(rid)["status"], "approved")         # the Always still covers a low request

    def test_link_page_creates_grant(self):
        rid = self.http()
        self.assertEqual(self.approve(rid, "approve_grant_risk_client_30", via="link"), 200)
        self.broker._by_id[rid].done.wait(10)
        self.assertEqual(self.events("grant_created")[0]["channel"], "link")
        self.assertEqual([(g["minutes"], g["kind"]) for g in self.broker.active_grants()], [(30, "risk")])

    def link_text(self, rid, decision):
        nonce = self.broker._by_id[rid].nonce
        r = urllib.request.Request(self.abase + f"/a/{nonce}", headers=H, method="POST",
                                   data=urllib.parse.urlencode({"decision": decision}).encode())
        try:
            got = urllib.request.urlopen(r, timeout=10)
            return got.status, got.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()

    def test_the_link_page_says_what_an_always_covers(self):
        rid = self.http()                                         # a GET: an older standing Always was reads only
        code, body = self.link_text(rid, "approve_grant_any_client_always")
        self.assertEqual(code, 200)
        self.assertIn("Always: everything with this credential, whatever its risk rating: web calls", body)
        self.assertNotIn("Always allow saved", body)              # not the older standing approval's words
        self.assertNotIn("reads only", body)

    def test_an_old_or_unknown_approve_value_on_the_link_page_is_refused_not_denied(self):
        rid = self.http()
        for old in ("approve_grant_ceiling_client_30", "approve_grant_exact_client_15", "approve_grant_root_client_5",
                    "approve_whatever"):
            code, body = self.link_text(rid, old)
            self.assertEqual(code, 400, old)
            self.assertIn("The request is still waiting", body)
            self.assertEqual(self.status_of(rid), "pending", old)
        self.assertEqual(self.link_text(rid, "approve")[0], 200)     # control: a current value decides it
        self.assertEqual(self.result(rid)["status"], "approved")

    def test_revoke_all_counts_timed_grants_only(self):
        self.grant_it(minutes="always", kind="risk")
        body = self.get("/policies")[1]
        self.assertTrue(self.broker.active_grants())                 # the premise: an Always grant is active
        self.assertNotIn("Revoke all", body)                         # it does not revoke an Always: nothing to count
        self.broker.summarizer = _Stub("x", "medium")
        self.grant_it(minutes=15, kind="risk")
        self.assertIn("Revoke all 1 timed grant<", self.get("/policies")[1])
        self.assertEqual(self.broker.credential_bindings("svc")["timed_grants"], 1)
        self.assertEqual(self.broker.credential_bindings("svc")["always"], 1)

    def test_the_env_release_note_shows_when_only_always_is_offered(self):
        self.broker.grants_cfg = {**self.broker.grants_cfg, "enabled": False}
        self.create_env()
        page = self.get("/")[1]
        self.assertIn("approve_grant_risk_client_always", page)      # the premise: Always is offered
        self.assertIn("releases the secret value to the requesting machine without asking", page)

    def test_csrf_required(self):
        rid = self.http()
        self.assertEqual(self.decide(rid, "approve_grant_15", csrf="bad")[0], 403)
        self.assertEqual(self.decide(rid, "approve_grant_15", csrf=None)[0], 403)
        self.assertEqual(self.decide(rid, "approve_grant_15", extra={"Origin": "https://evil.example"})[0], 403)
        self.assertEqual(self.broker.active_grants(), [])
        self.assertEqual(self.status_of(rid), "pending")

    def test_duration_validation(self):
        rid = self.http()
        for bad in ("approve_grant_7", "approve_grant_61", "approve_grant_0", "approve_grant_",
                    "approve_grant_-5", "approve_grant_x", "approve_grant_9999999999999999999"):
            code, loc, _ = self.decide(rid, bad)
            self.assertEqual(self.status_of(rid), "pending", bad)   # nothing claimed
            self.assertEqual(self.broker.active_grants(), [], bad)
            self.assertIn(loc, ("/?note=bad", "/?note=stale"))

    def test_link_bad_duration_is_400_and_request_stays_pending(self):
        rid = self.http()
        self.assertEqual(self.approve(rid, "approve_grant_7", via="link"), 400)
        self.assertEqual(self.status_of(rid), "pending")

    def test_denied_never_creates(self):
        rid = self.http()
        self.broker.decide_via("dashboard", rid, "deny", "alice", grant_minutes=15)
        self.assertEqual(self.broker.active_grants(), [])
        self.assertEqual(self.events("grant_created"), [])

    def test_decided_request_cannot_grant_and_double_click_safe(self):
        rid = self.http()
        self.assertEqual(self.approve(rid, "approve"), 303)
        self.broker._by_id[rid].done.wait(10)
        code, loc, _ = self.decide(rid, "approve_grant_risk_client_15")
        self.assertEqual(loc, "/?note=stale")
        self.assertEqual(self.broker.active_grants(), [])
        rid2 = self.http(path="/y")
        self.assertEqual(self.decide(rid2, "approve_grant_risk_client_15")[1], "/?note=grant")
        self.assertEqual(self.decide(rid2, "approve_grant_risk_client_15")[1], "/?note=stale")
        self.assertEqual(len(self.events("grant_created")), 1)

    def test_other_channels_cannot_create(self):
        rid = self.http()
        r = self.broker._by_id[rid]
        tok = "tok"
        import hashlib
        r.action_hash = hashlib.sha256(tok.encode()).digest()
        r.offered = frozenset(("approve", "deny"))
        code, _ = self.broker.decide_via("push", rid, "approve", "alice", token=tok, grant_minutes=15)
        self.assertEqual(code, 200)
        self.assertEqual(self.broker.active_grants(), [])
        self.assertEqual(self.events("grant_created"), [])

    def test_dashboard_card_has_the_chips_only_for_eligible_requests(self):
        self.http()
        _, page = self.get("/")
        self.assertIn("<span class=slbl>How long</span>", page)
        for m in (5, 15, 30, 60, "always"):    # one button per choice: the kind and the duration are in the value
            for k in ("risk", "any"):
                self.assertIn(f"name=decision value=approve_grant_{k}_client_{m}>", page)
                self.assertNotIn(f"approve_grant_{k}_any_{m}", page)       # every lasting choice: this client
        for old in ("exact", "ceiling", "host"):
            self.assertNotIn(f"approve_grant_{old}_", page)
        self.assertIn(">1 hr</label>", page)
        self.assertNotIn("approve_grant_120", page)
        self.assertNotIn("approve_grant_any_120", page)
        self.assertIn("value=risk checked", page)           # up to this rating is the default pick
        self.assertIn("-k-any value=any aria-label", page)
        link_nonce = next(iter(self.broker._by_nonce))
        _, lp = self.get(f"/a/{link_nonce}")
        self.assertIn(">5 min</label>", lp)

    def test_no_menu_for_store(self):
        self.api("POST", "/v1/requests", {"mode": "store", "names": ["svc"], "op": "update", "value": "v"})
        _, page = self.get("/")
        self.assertNotIn("<div class=gcard", page)
        self.assertNotIn("approve_grant_", page)
        rid = self.pending_id()
        self.assertEqual(self.decide(rid, "approve_grant_risk_client_15")[0], 303)
        self.assertEqual(self.broker.active_grants(), [])
        self.assertTrue(self.events("grant_refused")[0]["reason"].startswith("storing"))
        self.assertEqual(self.decide(self.http(), "approve_grant_any_client_always")[1], "/?note=always")   # control
        self.assertEqual(len(self.broker.active_grants()), 1)

class Using(Base):
    def test_same_secret_is_auto_approved_with_audit(self):
        self.grant_it()
        n = len(self.notifier.sent)
        rid = self.http(path="/again")
        self.assertEqual(self.result(rid)["status"], "approved")
        self.assertEqual(len(self.notifier.sent), n)           # no prompt
        ap = [e for e in self.events("approved") if e["id"] == rid][0]
        self.assertEqual(ap["via"], "policy")
        self.assertTrue(ap["grant_id"])
        used = [e for e in self.events("grant_used") if e["id"] == rid][0]
        self.assertTrue(0 < used["grant_left_s"] <= 900)
        self.assertEqual(self.events("http_executed")[-1]["id"], rid)

    def test_history_row_and_popover_show_the_grant(self):
        self.grant_it()
        rid = self.http()
        self.result(rid)
        row, evs = self.broker.history.detail(rid)
        self.assertEqual(row["outcome"], "auto-approved")
        self.assertTrue(row["grant_id"])
        _, frag = self.get(f"/request/{rid}?fragment=1")
        self.assertIn("standing approval (15 min, everything on this credential)", frag)
        self.assertIn("min left when used", frag)
        first = [r for r in self.broker.history.rows() if r["outcome"] == "approved"][-1]
        _, frag2 = self.get(f"/request/{first['id']}?fragment=1")
        self.assertIn("approve for 15 min", frag2)

    def test_other_secret_prompts(self):
        self.grant_it()
        n = len(self.notifier.sent)
        self.http(("other",))
        self.assertEqual(len(self.notifier.sent), n + 1)

    def test_set_equality_subset_and_superset_prompt(self):
        self.grant_it(("svc", "other"))
        n = len(self.notifier.sent)
        self.assertEqual(self.result(self.http(("other", "svc")))["status"], "approved")  # same set
        self.assertEqual(len(self.notifier.sent), n)
        self.http(("svc",))                                    # subset prompts
        self.assertEqual(len(self.notifier.sent), n + 1)
        self.broker.decide_via("dashboard", self.pending_id(), "approve", "alice")
        self.grant_it(("svc",), 5)                             # a separate grant for {svc}
        self.assertEqual(len(self.broker.active_grants()), 2)

    def test_superset_prompts(self):
        self.grant_it(("svc",))
        n = len(self.notifier.sent)
        self.http(("svc", "other"))
        self.assertEqual(len(self.notifier.sent), n + 1)

    def test_an_old_exact_grant_still_covers_only_the_same_request(self):
        # no card makes one now; one made before keeps working until it expires
        rid = self.http()
        from secret_broker import approvalopts as aopts
        r = self.broker._by_id[rid]
        g = self.old_grant("exact", rid, match=aopts.fingerprint(r.mode, r.spec, None))
        self.broker.decide_via("dashboard", rid, "approve", "alice")
        self.assertEqual((g["kind"], g["mode"]), ("exact", "http"))
        n = len(self.notifier.sent)
        self.assertEqual(self.result(self.http())["status"], "approved")           # the same call again
        self.assertEqual(len(self.notifier.sent), n)
        rid = self.http(path="/other")                                           # another path asks
        self.assertEqual(len(self.notifier.sent), n + 1)
        sk = self.events("grant_skipped")[0]
        self.assertEqual((sk["id"], sk["reason"], sk["grant_kind"]), (rid, "fingerprint", "exact"))
        self.http(method="POST")                                                 # and another method
        self.assertEqual(len(self.notifier.sent), n + 2)

    def test_a_skip_names_the_operator_cap_when_that_is_what_failed(self):
        # review N1: an up-to-medium grant, then the operator lowers timed_grants.max_risk to low
        self.broker.summarizer = _Stub("x", "medium")
        self.grant_it(kind="risk")
        self.assertEqual(self.broker.active_grants()[0]["max_risk"], "medium")
        self.broker.grants_cfg["max_risk"] = "low"
        rid = self.http(path="/again")
        sk = self.events("grant_skipped")[-1]
        self.assertEqual((sk["id"], sk["reason"], sk["max_risk"]), (rid, "risk", "low"))
        self.broker.grants_cfg["max_risk"] = "high"                             # control: the grant's own ceiling
        self.broker.summarizer = _Stub("x", "high")
        rid = self.http(path="/high")
        sk = self.events("grant_skipped")[-1]
        self.assertEqual((sk["id"], sk["reason"], sk["max_risk"]), (rid, "risk", "medium"))

    def test_risk_grant_covers_every_use_up_to_the_rating(self):
        self.grant_it(kind="risk")
        g = self.broker.active_grants()[0]
        self.assertEqual((g["kind"], g["mode"], g["max_risk"], g["origin"]), ("risk", "*", "low", "http"))
        n = len(self.notifier.sent)
        for m in ("GET", "DELETE", "PUT"):
            self.assertEqual(self.result(self.http(method=m, path="/" + m))["status"], "approved", m)
        rid = json.loads(self.create_env()[1])["id"]                            # another kind of use, rated low
        self.assertEqual(self.result(rid)["status"], "approved")
        self.assertEqual(len(self.notifier.sent), n)
        self.broker.summarizer = _Stub("x", "medium")                           # rated above the grant asks
        rid = self.http(path="/med")
        self.assertEqual(len(self.notifier.sent), n + 1)
        sk = self.events("grant_skipped")[0]
        self.assertEqual((sk["id"], sk["reason"]), (rid, "risk"))
        self.broker.summarizer = None                                            # an unrated request asks
        rid = self.http(path="/none")
        self.assertEqual(len(self.notifier.sent), n + 2)
        self.assertEqual((self.events("grant_skipped")[-1]["id"], self.events("grant_skipped")[-1]["reason"]),
                         (rid, "risk"))

    def test_a_risk_grant_never_covers_another_credential(self):
        self.grant_it(kind="risk")
        n = len(self.notifier.sent)
        self.sign()                                             # another credential (an SSH key) asks
        self.http(("other",))
        self.assertEqual(len(self.notifier.sent), n + 2)

    def test_any_grant_covers_every_method(self):
        self.grant_it(method="GET")
        g = self.broker.active_grants()[0]
        self.assertEqual((g["kind"], g["mode"]), ("any", "*"))
        n = len(self.notifier.sent)
        for m in ("GET", "DELETE", "PUT"):
            self.assertEqual(self.result(self.http(method=m, path="/" + m))["status"], "approved", m)
        self.assertEqual(len(self.notifier.sent), n)

    def test_a_page_from_before_cannot_make_a_grant_of_an_old_kind(self):
        # approve_grant_<minutes> with a grant_kind radio was an exact or ceiling grant: neither is made now, so
        # nothing is claimed and the approver reloads the card
        rid = self.http()
        self.assertEqual(self.decide(rid, "approve_grant_15", form_extra={"grant_kind": "any"})[1], "/?note=bad")
        self.assertEqual(self.status_of(rid), "pending")
        self.assertEqual(self.broker.active_grants(), [])
        self.assertEqual(self.decide(rid, "approve_grant_any_15")[1], "/?note=grant")    # option 4 still means any
        self.broker._by_id[rid].done.wait(10)
        self.assertEqual(self.broker.active_grants()[0]["kind"], "any")

    def test_an_unverified_ssh_login_offers_everything_only(self):
        rid = self.sign()                                         # no verified server: nothing to pin `risk` to
        r = self.broker._by_id[rid]
        self.assertEqual(r.risk["level"], "high")                 # a signature is always rated high
        self.assertIsNone(self.broker.grant_target(r))
        self.assertEqual(self.broker.grant_kinds(r)[0], ["any"])  # with its confirmation, never an unconfirmed risk
        self.assertEqual(self.decide(rid, "approve_grant_risk_client_5")[0], 303)
        self.broker._by_id[rid].done.wait(10)
        self.assertEqual(self.broker.active_grants(), [])
        self.assertEqual(self.events("grant_refused")[-1]["reason"], "kind_not_offered")
        with self.assertRaises(ValueError):                       # nor can the store hold one
            self.broker.grants.add(["deploy"], 5, "risk", "*", "alice", "dashboard", rid, client=r.client["id"],
                                   origin="ssh_sign", max_risk="high")
        with self.assertRaises(ValueError):                       # nor a host-less SSH Always of either kind
            self.broker.grants.add(["deploy"], None, "any", "*", "alice", "dashboard", rid, client=r.client["id"],
                                   origin="ssh_sign")
        with self.assertRaises(ValueError):                       # the store checks the loaded form the same way
            self.broker.grants._parse_new({"id": "0123abcd", "secrets": ["deploy"], "mode": "*", "kind": "any",
                                           "client": r.client["id"], "origin": "ssh_sign", "minutes": None,
                                           "created_at": 1.0, "expires_at": None, "created_by": "a",
                                           "channel": "dashboard", "request_id": rid})
        rid = self.sign()
        self.assertEqual(self.decide(rid, "approve_grant_any_client_5")[1], "/?note=grant")
        self.broker._by_id[rid].done.wait(10)
        self.assertEqual([g["kind"] for g in self.broker.active_grants()], ["any"])
        self.assertEqual(self.result(self.sign())["status"], "approved")

    def test_a_verified_ssh_login_gets_the_one_tap_allow_as_any_other(self):
        # rated high by code, and treated as any other request (Ryan, 2026-12-31) once its server is verified
        rid = self.sign()
        r = self.broker._by_id[rid]
        self.assertFalse(self.broker.quick_grant_ok(r))           # unverified: only everything, never one tap
        with mock.patch.object(type(self.broker), "grant_target", lambda b, req: ("SHA256:" + "A" * 43, "git")):
            self.assertEqual(self.broker.grant_kinds(r)[0], ["risk", "any"])
            self.assertTrue(self.broker.quick_grant_ok(r))
            self.assertEqual(self.broker._notify_grant(r, 15), ("risk", 15))
            # a warning about which machine it is: never one tap, on any place (the card picks Once)
            for flag in ("machine_mismatch", "bind_invalid", "chain_mismatch"):
                with self.subTest(flag=flag):
                    r.spec.setdefault("host", {})[flag] = True
                    self.assertFalse(self.broker.quick_grant_ok(r))
                    self.assertIsNone(self.broker._notify_grant(r, 15))
                    v = approver_api.request_view(self.broker, r, api=4)
                    self.assertIsNone(v["default_grant"])
                    self.assertFalse([a for a in approver_api.offered_actions(self.broker, r, 2)
                                      if a.startswith("grant:")])
                    del r.spec["host"][flag]
            for key in ("pinned_mismatch", "mismatch"):
                with self.subTest(key=key), mock.patch.object(type(self.broker), "server_naming",
                                                              lambda b, req, k=key: {k: True}):
                    self.assertFalse(self.broker.quick_grant_ok(r))
            self.assertTrue(self.broker.quick_grant_ok(r))         # control: the warning was the reason

    def test_no_model_verdict_is_no_rating(self):
        self.broker.summarizer = _Stub("x", "high")
        rid = self.http(path="/h", method="DELETE")
        self.assertEqual(self.broker.grant_kinds(self.broker._by_id[rid])[0], ["risk", "any"])   # control: rated
        self.assertEqual(self.decide(rid, "approve_grant_risk_client_15")[1], "/?note=grant")
        self.broker._by_id[rid].done.wait(10)
        self.assertEqual([(g["kind"], g["max_risk"]) for g in self.broker.active_grants()], [("risk", "high")])
        self.broker.summarizer = None                            # no verdict: "treated as high", but unrated
        rid = self.http(path="/u", method="DELETE")
        r = self.broker._by_id[rid]
        self.assertEqual((r.risk["level"], r.risk["model"]), ("high", None))     # the premise
        self.assertEqual(r.status, "pending")                     # the high risk grant does not cover it
        self.assertEqual(self.events("grant_skipped")[-1]["reason"], "risk")
        self.assertEqual(self.broker.grant_kinds(r)[0], ["any"])  # and only everything can be made on it

    def test_a_kind_not_offered_approves_once(self):
        rid = self.http()
        self.broker._by_id[rid].risk = None                     # unrated: only everything is offered
        self.assertEqual(self.broker.grant_kinds(self.broker._by_id[rid])[0], ["any"])
        self.assertEqual(self.decide(rid, "approve_grant_risk_client_5")[0], 303)
        self.broker._by_id[rid].done.wait(10)
        self.assertEqual(self.status_of(rid), "approved")
        self.assertEqual(self.broker.active_grants(), [])
        ev = self.events("grant_refused")[0]
        self.assertEqual((ev["grant_kind"], ev["reason"]), ("risk", "kind_not_offered"))

    def test_store_always_asks_under_a_risk_grant(self):
        self.grant_it(kind="risk")
        n = len(self.notifier.sent)
        self.api("POST", "/v1/requests", {"mode": "store", "names": ["svc"], "op": "update", "value": "v"})
        self.assertEqual(len(self.notifier.sent), n + 1)
        self.assertEqual(next(r for r in self.broker._by_id.values() if r.mode == "store").status, "pending")

    def test_any_grant_covers_run_with_secret_but_never_store(self):
        self.grant_it()
        n = len(self.notifier.sent)
        rid = json.loads(self.create_env()[1])["id"]
        self.assertEqual(self.result(rid)["status"], "approved")
        self.assertEqual(len(self.notifier.sent), n)
        self.api("POST", "/v1/requests", {"mode": "store", "names": ["svc"], "op": "update", "value": "v"})
        self.assertEqual(len(self.notifier.sent), n + 1)

    def test_ssh_sign_uses_grant(self):
        rid = self.sign()
        self.assertEqual(self.approve(rid, "approve_grant_any_5"), 303)
        self.broker._by_id[rid].done.wait(10)
        n = len(self.notifier.sent)
        rid2 = self.sign()
        got = self.result(rid2)
        self.assertEqual(got["status"], "approved")
        self.assertIn("ssh_signature", got)
        self.assertEqual(len(self.notifier.sent), n)

    def test_expiry_exactly_at_deadline(self):
        self.grant_it()
        exp = self.broker.active_grants()[0]["expires_at"]
        real_now = time.time()
        self.offset += (exp - real_now) - 0.5
        self.assertEqual(len(self.broker.active_grants()), 1)
        self.offset += 0.5 + 0.001
        self.assertEqual(self.broker.active_grants(), [])
        self.assertEqual(len(self.events("grant_expired")), 1)
        n = len(self.notifier.sent)
        self.http()
        self.assertEqual(len(self.notifier.sent), n + 1)

    def test_expiry_is_audited_by_sweep_and_absolute(self):
        self.grant_it(minutes=5)
        self.offset += 200
        self.http(path="/mid")                          # use does not extend
        self.offset += 200
        self.assertEqual(self.broker.grants.sweep()[0]["secrets"], ["svc"])
        self.assertEqual(len(self.events("grant_expired")), 1)

    def test_revoke(self):
        self.grant_it()
        gid = self.broker.active_grants()[0]["id"]
        self.assertTrue(self.broker.revoke_grant(gid, "alice", "1.2.3.4", None))
        self.assertFalse(self.broker.revoke_grant(gid, "alice"))
        ev = self.events("grant_revoked")[0]
        self.assertEqual((ev["grant_id"], ev["secrets"], ev["revoked_by"], ev["created_by"]),
                         (gid, ["svc"], "alice", "alice"))
        n = len(self.notifier.sent)
        self.http()
        self.assertEqual(len(self.notifier.sent), n + 1)

    def test_concurrent_requests_share_one_grant(self):
        self.grant_it()
        n = len(self.notifier.sent)
        out = []
        ts = [threading.Thread(target=lambda i=i: out.append(self.http(path=f"/c{i}"))) for i in range(2)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual([self.result(r)["status"] for r in out], ["approved", "approved"])
        self.assertEqual(len(self.notifier.sent), n)


class NoCeilingByDefault(Base):
    """`timed_grants.max_risk` defaults to high: a timed grant releases at any risk."""
    risk = "high"

    def test_high_risk_and_missing_verdict_are_released(self):
        self.grant_it()
        n = len(self.notifier.sent)
        self.assertEqual(self.result(self.http())["status"], "approved")
        self.broker.summarizer = None
        self.assertEqual(self.result(self.http(path="/y"))["status"], "approved")
        self.assertEqual(len(self.notifier.sent), n)
        self.assertEqual(self.events("grant_skipped"), [])
        self.assertEqual(self.events("config_warning"), [])


class RiskCeiling(Base):
    """An operator may opt in to a ceiling for timed grants."""
    risk = "medium"
    grants_cfg = {"max_risk": "low"}

    def test_above_ceiling_prompts_and_audits_skip(self):
        self.grant_it()
        n = len(self.notifier.sent)
        rid = self.http()
        self.assertEqual(len(self.notifier.sent), n + 1)
        sk = self.events("grant_skipped")[0]
        self.assertEqual((sk["id"], sk["reason"], sk["max_risk"]), (rid, "risk", "low"))
        self.assertEqual(self.events("grant_used"), [])

    def test_within_ceiling_and_missing_verdict(self):
        self.grant_it()
        self.broker.summarizer = _Stub("x", "low")
        self.assertEqual(self.result(self.http())["status"], "approved")
        self.broker.summarizer = None                    # no verdict counts as high
        n = len(self.notifier.sent)
        self.http()
        self.assertEqual(len(self.notifier.sent), n + 1)


class CeilingNone(Base):
    grants_cfg = {"max_risk": "none"}

    def test_none_never_uses(self):
        self.grant_it()
        n = len(self.notifier.sent)
        self.http()
        self.assertEqual(len(self.notifier.sent), n + 1)


class Disabled(Base):
    grants_cfg = {"enabled": False}

    def test_menu_hidden_and_decision_rejected(self):
        rid = self.http()
        _, page = self.get("/")
        for m in (5, 15, 30, 60):
            self.assertNotIn(f"approve_grant_risk_client_{m}", page)
        self.assertIn("approve_grant_risk_client_always", page)    # Always does not depend on timed grants
        self.assertEqual(self.decide(rid, "approve_grant_risk_client_15")[1], "/?note=bad")
        self.assertEqual(self.status_of(rid), "pending")
        _, pol = self.get("/policies")
        self.assertIn("turned off", pol)
        _, cred = self.get("/credentials/svc?tab=policies")
        self.assertIn("Time-boxed grants are turned off", cred)
        code, st = self.api("GET", "/v1/status")
        self.assertEqual(code, 200)
        self.assertIn("features", json.loads(st))
        self.assertNotIn("grant", st)

    def test_persisted_grants_ignored(self):
        path = os.path.join(os.path.dirname(self.audit), "grants.json")
        with open(path, "w") as f:
            json.dump({"version": 4, "grants": [{
                "id": "ab", "secrets": ["svc"], "scope": "read", "minutes": 5, "created_at": time.time(),
                "expires_at": time.time() + 300, "created_by": "alice"}]}, f)
        on = Broker(dict(self.broker.cfg, timed_grants={"enabled": True}), self.broker.backend,
                    FakeNotifier(), self.audit)
        self.assertEqual([g["secrets"] for g in on.active_grants()], [["svc"]])   # the file is well formed
        b = Broker(dict(self.broker.cfg, timed_grants={"enabled": False}), self.broker.backend,
                   FakeNotifier(), self.audit)
        self.assertEqual(b.active_grants(), [])
        self.assertEqual(b.grants.active(), [])                 # and never loaded into the store


class Persistence(Base):
    def reload(self):
        return Broker(dict(self.broker.cfg), self.broker.backend, FakeNotifier(), self.audit)

    def path(self):
        return os.path.join(os.path.dirname(self.audit), "grants.json")

    def test_survives_restart_0600_no_secrets(self):
        self.grant_it()
        self.assertEqual(os.stat(self.path()).st_mode & 0o777, 0o600)
        with open(self.path()) as f:
            raw = f.read()
        self.assertNotIn("s3cr3t", raw)
        self.assertNotIn("nonce", raw)
        b = self.reload()
        self.assertEqual([g["secrets"] for g in b.active_grants()], [["svc"]])

    def test_kind_and_set_persist(self):
        self.grant_it(("svc", "other"), kind="risk")
        self.broker.summarizer = _Stub("x", "medium")             # above the first grant, so it asks again
        self.grant_it(("svc", "other"), kind="any", minutes="always", method="POST")
        b = self.reload()
        got = sorted((g["secrets"], g["kind"], g.get("max_risk"), g["expires_at"] is None) for g in b.active_grants())
        self.assertEqual(got, [(["other", "svc"], "any", None, True), (["other", "svc"], "risk", "low", False)])
        with open(self.path()) as f:
            data = json.load(f)
        self.assertEqual((data["version"], len(data["approval_grants"])), (6, 2))
        self.assertNotIn("grants", data)
        # made from this client's card: for this client, which is who asked
        self.assertEqual({x["client"] for x in b.grants.candidates(["svc", "other"], client=self.agent_id)},
                         {self.agent_id})
        self.assertEqual(b.grants.candidates(["svc"], client=self.agent_id), [])

    def write_old(self, entries, version=4, key="grants"):
        with open(self.path(), "w") as f:
            json.dump({"version": version, key: entries}, f)

    def old(self, **kw):
        return {"id": "ab", "secrets": ["svc"], "scope": "read", "minutes": 5, "created_at": time.time(),
                "expires_at": time.time() + 300, "created_by": "x", **kw}

    def test_old_read_grant_migrates_to_reads_only_never_wider(self):
        self.write_old([self.old(mode="http")], version=5, key="client_grants")
        b = self.reload()
        g = b.active_grants()[0]
        self.assertEqual((g["kind"], g["mode"], g["methods"]), ("any", "http", ["GET", "HEAD", "OPTIONS"]))
        with open(self.path()) as f:
            self.assertEqual(json.load(f)["version"], 6)                     # converted once, then saved
        b.summarizer = _Stub("x", "low")
        from secret_broker import approvalopts as aopts
        v = aopts.view("http", {"method": "DELETE", "url": "http://x/", "headers": {}}, ["svc"], "*", "low",
                       None, False)
        self.assertFalse(aopts.covers(g, v)[0])
        v = aopts.view("env", {"argv": ["echo"]}, ["svc"], "*", "low", None, False)
        self.assertFalse(aopts.covers(g, v)[0])                               # a web grant never covers env

    def test_old_modeless_read_grant_stays_web_reads_only(self):
        # review M2: a grant saved before grants recorded a mode, with scope read, covered web GET/HEAD/OPTIONS only
        self.write_old([self.old()])
        g = self.reload().active_grants()[0]
        self.assertEqual((g["kind"], g["mode"], g["methods"]), ("any", "http", ["GET", "HEAD", "OPTIONS"]))
        from secret_broker import approvalopts as aopts
        get = aopts.view("http", {"method": "GET", "url": "http://x/", "headers": {}}, ["svc"], "*", "low", None,
                         False)
        self.assertTrue(aopts.covers(g, get)[0])
        for method in ("POST", "PUT", "DELETE"):
            v = aopts.view("http", {"method": method, "url": "http://x/", "headers": {}}, ["svc"], "*", "low",
                           None, False)
            self.assertEqual(aopts.covers(g, v), (False, "method"), method)
        v = aopts.view("ssh_sign", {}, ["svc"], "*", "high", None, False)
        self.assertFalse(aopts.covers(g, v)[0])

    def test_old_read_grant_for_another_mode_covered_nothing_and_is_dropped(self):
        for mode in ("env", "ssh_sign"):
            self.write_old([self.old(mode=mode)], version=5, key="client_grants")
            self.assertEqual(self.reload().active_grants(), [], mode)
        self.assertEqual([e["reason"] for e in self.events("grant_dropped")],
                         ["a reads-only grant for this mode covered nothing"] * 2)

    def test_a_grant_created_in_the_future_is_dropped(self):
        # review M3: clipping from its own creation would leave it active for a day
        now = time.time()
        self.write_old([{**self.old(scope="any", mode="http"), "created_at": now + 86400, "minutes": 60,
                         "expires_at": now + 90000}], version=5, key="client_grants")
        self.assertEqual(self.reload().active_grants(), [])
        self.assertEqual(self.events("grant_dropped")[-1]["reason"], "created in the future or past the cap from now")
        self.write_old([{"id": "cd", "kind": "any", "mode": "http", "secrets": ["svc"], "client": "*",
                         "minutes": 60, "created_at": now + 86400, "expires_at": now + 90000, "created_by": "x"}],
                       version=6, key="approval_grants")
        self.assertEqual(self.reload().active_grants(), [])

    def test_old_exec_grant_on_an_unpinned_host_is_dropped(self):
        self.write_old([self.old(scope="any", mode="exec", target=["nas", 22, "ryan"], max_risk="low")],
                       version=5, key="exec_grants")
        self.assertEqual(self.reload().active_grants(), [])
        self.assertEqual(self.events("grant_dropped")[0]["reason"], "its host is no longer pinned")

    def test_expired_dropped_on_load_and_audited(self):
        self.grant_it(minutes=5)
        self.offset += 400
        b = self.reload()
        self.assertEqual(b.active_grants(), [])
        self.assertEqual(len(self.events("grant_expired")), 1)

    def test_corrupt_file_fails_closed(self):
        with open(self.path(), "w") as f:
            f.write("{not json")
        b = self.reload()
        self.assertEqual(b.active_grants(), [])
        self.assertEqual(len(self.events("grants_file_corrupt")), 1)

    def test_implausible_deadline_clipped_to_its_length(self):
        self.write_old([self.old()])                                   # a sane deadline loads as it is
        self.assertEqual([g["secrets"] for g in self.reload().active_grants()], [["svc"]])
        self.write_old([self.old(expires_at=time.time() + 86400)])
        g = self.reload().active_grants()[0]
        self.assertLessEqual(g["expires_at"], time.time() + 301)       # 5 minutes from when it was made, not a day
        self.write_old([self.old(minutes=1440, expires_at=time.time() + 86400)])
        g = self.reload().active_grants()[0]
        self.assertEqual(g["minutes"], 60)                             # an old day-long grant: one hour at most
        self.assertLessEqual(g["expires_at"], time.time() + 3601)
        self.write_old([self.old(created_at=time.time() - 7200, minutes=1440, expires_at=time.time() + 86400)])
        self.assertEqual(self.reload().active_grants(), [])
        self.assertEqual(len(self.events("grant_dropped")), 1)

    def test_revoke_persists(self):
        self.grant_it()
        self.broker.revoke_grant(self.broker.active_grants()[0]["id"], "alice")
        self.assertEqual(self.reload().active_grants(), [])


class Config(unittest.TestCase):
    def bad(self, raw, field):
        with self.assertRaises(ValueError) as cm:
            grants_mod.parse_config(raw)
        self.assertIn(field, str(cm.exception))

    def test_defaults(self):
        self.assertEqual(grants_mod.parse_config(None), {
            "enabled": True, "durations": [5, 15, 30, 60], "max_minutes": 60, "max_risk": "high",
            "kinds": ["exact", "ceiling", "risk", "any", "root", "host"], "host_durations": [15, 60, 240]})
        self.assertEqual(grants_mod.offered_kinds(grants_mod.parse_config(None)), ["risk", "any"])
        # a config from before that listed ceiling keeps "up to this rating"; one without it offers only any
        self.assertEqual(grants_mod.offered_kinds(grants_mod.parse_config({"kinds": ["ceiling", "any"]})),
                         ["risk", "any"])
        self.assertEqual(grants_mod.offered_kinds(grants_mod.parse_config({"kinds": ["exact", "any"]})), ["any"])

    def test_validation_names_fields(self):
        self.bad("x", "timed_grants must")
        self.bad({"enabled": "yes"}, "timed_grants.enabled")
        self.bad({"durations": []}, "timed_grants.durations")
        self.bad({"durations": [0]}, "timed_grants.durations")
        self.bad({"durations": [5, 5]}, "timed_grants.durations")
        self.bad({"durations": [90]}, "timed_grants.durations")
        self.bad({"durations": [1.5]}, "timed_grants.durations")
        self.bad({"durations": [True]}, "timed_grants.durations")
        self.bad({"durations": [1, 2, 3, 4, 5, 6, 7]}, "timed_grants.durations")
        self.bad({"max_minutes": 0}, "timed_grants.max_minutes")
        self.bad({"max_minutes": 99999}, "timed_grants.max_minutes")
        self.bad({"max_risk": "extreme"}, "timed_grants.max_risk")
        self.bad({"bogus": 1}, "timed_grants.bogus")

    def test_sorted_and_old_longer_durations_clipped_to_an_hour(self):
        c = grants_mod.parse_config({"durations": [120, 10], "max_minutes": 180})
        self.assertEqual((c["durations"], c["max_minutes"]), ([10], 60))
        self.assertEqual(grants_mod.parse_config({"durations": [30, 5]})["durations"], [5, 30])

    def test_kinds_validated(self):
        self.assertEqual(grants_mod.parse_config({"kinds": ["exact"]})["kinds"], ["exact"])
        self.bad({"kinds": ["everything"]}, "timed_grants.kinds")
        self.bad({"kinds": []}, "timed_grants.kinds")

    def test_broker_refuses_bad_config(self):
        with self.assertRaises(ValueError):
            import tempfile
            p = os.path.join(tempfile.mkdtemp(), "v.json")
            with open(p, "w") as f:
                f.write("{}")
            Broker({"timed_grants": {"durations": [500]}, "secrets": {}}, FileBackend(p),
                   FakeNotifier(), None)


class CardLayout(Base):
    def card(self, page):
        m = re.search(r"<article class=req.*?</article>", page, re.S)
        self.assertTrue(m)
        return m.group(0)

    def buttons(self, card):
        """[(value, title, sub)] of every action button of a settings card (one shows at a time)."""
        return re.findall(r"<button class='btn approve go b\d+[^']*' aria-label='[^']*' name=decision value=(\S+?)>"
                          r"<b>(.*?)</b>(?:<small>(.*?)</small>)?</button>", card)

    def gates(self, card):
        """{button class: the CSS selector that shows it}."""
        return {m.group(2): m.group(1) for m in re.finditer(r"#\S+? ((?:#[\w-]+:checked~?)+)~\.ggo \.(b\d+)\{display:flex\}",
                                                            card)}

    def test_settings_then_one_primary_action_and_a_secondary_deny(self):
        self.http()
        card = self.card(self.get("/")[1])
        start = card.index("<div class=gcard")
        rows = [m.group(1) for m in re.finditer(r"<div class='seg (\w+)' role=group aria-label='([^']*)'>", card)]
        self.assertEqual(rows, ["gdur", "gcov"])                        # no Who: every lasting choice is this client
        self.assertIn("<span class=slbl>How long</span>", card)
        self.assertIn("<span class=slbl>Covers</span>", card)
        go = card.index("<div class=ggo>")
        self.assertLess(start, go)                                       # settings first, then the action
        self.assertGreater(go, card.index("<span class=slbl>Covers</span>"))
        # settings are labels for radios, never buttons; the only buttons are the actions and Deny
        settings = card[start:go]
        self.assertNotIn("<button", settings)
        self.assertNotIn("<details", card[start:])                      # nothing nested
        self.assertNotIn("<select", card[start:])
        self.assertIn("<button class='btn deny2' name=decision value=deny>Deny</button>", card)
        self.assertEqual(card.count("value=deny>"), 1)
        # design v2: the default is a timed approval for the approver's usual duration (30 min with no history);
        # Once is still there, and its button is the plain approve
        self.assertRegex(card, r"name=g_dur id=[\w-]+-d-2 value=30 checked")
        self.assertNotRegex(card, r"value=once checked")
        self.assertIn("name=decision value=approve><b>Approve once</b></button>", card)
        self.assertRegex(page_css := self.get("/")[1], r"\.btn\.deny2\{[^}]*background:transparent")
        self.assertRegex(page_css, r"\.gcard \.gcov\{display:none\}")
        self.assertRegex(page_css, r"\.ggo \.go\{display:none;")

    def exactly_one(self, card):
        """Every combination of settings (one radio checked per group) shows exactly one action button."""
        import itertools
        groups = {}
        for name, rid in re.findall(r"<input type=radio class='[^']*' name=(\w+) id=([\w-]+) ", card):
            groups.setdefault(name, []).append(rid)
        gates = [set(re.findall(r"#([\w-]+):checked", g)) for g in self.gates(card).values()]
        self.assertEqual(len(gates), len(self.buttons(card)))
        for combo in itertools.product(*groups.values()):
            shown = [g for g in gates if g <= set(combo)]
            self.assertEqual(len(shown), 1, combo)
        return groups

    def test_exactly_one_button_shows_for_every_setting(self):
        rid = self.http()
        card = self.card(self.get("/")[1])
        groups = self.exactly_one(card)
        self.assertEqual(sorted(groups), ["g_cov", "g_dur"])
        vals = {v for v, _, _ in self.buttons(card)}
        kinds, _, _ = self.broker.grant_texts(self.broker._by_id[rid])
        self.assertEqual(kinds, ["risk", "any"])
        for m in self.broker.grant_durations() + ["always"]:
            for k in kinds:
                self.assertIn(f"approve_grant_{k}_client_{m}", vals)
        self.assertIn("approve", vals)
        self.assertEqual(len(vals), 1 + 2 * 5)

    def test_every_button_label_says_exactly_what_its_value_grants(self):
        rid = self.http()
        card = self.card(self.get("/")[1])
        _, labels, _ = self.broker.grant_texts(self.broker._by_id[rid])
        _, alabels, _ = self.broker.grant_texts(self.broker._by_id[rid], always=True)
        seen = 0
        for value, title, sub in self.buttons(card):
            if not value.startswith("approve_grant_"):
                continue
            _, _, k, w, m = value.split("_")
            self.assertEqual(w, "client")
            if m == "always":
                self.assertEqual(title, {"any": "Always approve everything", "risk": "Always allow"}[k])
                self.assertEqual(sub, html.escape(alabels[k]))
            else:
                when = "1 hr" if m == "60" else f"{m} min"
                self.assertEqual(title, f"{ {'any': 'Approve everything', 'risk': 'Allow'}[k]} for {when}")
                self.assertEqual(sub, html.escape(labels[k]))
            seen += 1
        self.assertEqual(seen, 2 * 5)                     # risk and any; 4 durations and Always
        # the gate of each button is its own duration and its own kind
        for cls, gate in self.gates(card).items():
            value = re.search(rf"class='btn approve go {cls}[ ']\S*? aria-label='[^']*' name=decision value=(\S+?)>",
                              card).group(1)
            if value.startswith("approve_grant_"):
                _, _, k, w, m = value.split("_")
                slot = "al" if m == "always" else self.broker.grant_durations().index(int(m))
                self.assertIn(f"-d-{slot}:checked", gate)
                self.assertIn(f"-k-{k}:checked", gate)
            else:
                self.assertEqual(value, "approve")
                self.assertRegex(gate, r"^#[\w-]+-d-once:checked$")

    def test_the_default_duration_is_the_approvers_last_one(self):
        self.broker.grant_prefs.remember(self.broker.cfg.get("allowed_user"), 60)
        self.http()
        card = self.card(self.get("/")[1])
        self.assertRegex(card, r"name=g_dur id=[\w-]+-d-3 value=60 checked")
        self.assertEqual(len(re.findall(r"name=g_dur id=\S+ value=\S+ checked", card)), 1)   # one pick only
        self.assertRegex(card, r"-k-risk value=risk checked")
        _, lp = self.get(f"/a/{next(iter(self.broker._by_nonce))}")
        self.assertRegex(lp, r"name=g_dur id=[\w-]+-d-3 value=60 checked")

    def test_failed_is_grey_and_denied_red_in_history(self):
        from secret_broker import broker as b
        self.assertEqual([b._outcome_kind(o) for o in ("approved", "auto-approved", "denied", "failed", "expired")],
                         ["ok", "ok", "bad", "plain", "plain"])

    def test_deny_sits_left_of_approve(self):
        self.http()
        page = self.get("/")[1]
        self.assertIn(".ggo .deny2{order:-1}", page)       # the DOM keeps Approve first (Enter still approves)

    def test_the_four_facts_lead_and_the_rest_is_under_advanced(self):
        self.http()
        card = self.card(self.get("/")[1])
        facts = card.index("<div class=facts>")
        adv = card.index("<details class=adv><summary>Advanced</summary>")
        self.assertLess(card.index("<h2>"), facts)                       # the credential is the heading
        self.assertLess(facts, adv)
        head = card[facts:adv]
        self.assertIn("<span class='rbadge low'>Low risk</span>", head)
        self.assertIn("<span class=aitag", head)                         # the model's text is marked AI
        self.assertIn("Reads things", head)
        self.assertIn("<span class=flab>Machine</span> <b>test-agent</b>", head)
        rest = card[adv:card.index("</details>", adv)]
        for part in ("class='risk low'", "Client: <b>test-agent</b>", "Claimed source (unverified)"):
            self.assertIn(part, rest)
        self.assertLess(card.index("</details>", adv), card.index("<div class=gcard"))  # the action is outside

    def test_option_4_is_never_the_default_and_warns_while_picked(self):
        self.http(method="POST")
        card = self.card(self.get("/")[1])
        self.assertRegex(card, r"-k-any value=any aria-label='everything with this credential, whatever its risk "
                               r"rating: [^']*'>")
        self.assertNotRegex(card, r"value=any checked")
        self.assertRegex(card, r"name=g_cov id=[\w-]+-k-risk value=risk checked")
        self.assertIn(">Everything on this credential</label>", card)
        warn = re.search(r"<p class=.gwarn gwarn-any.>(.*?)</p>", card, re.S).group(1)
        self.assertIn("whatever its risk rating", warn)
        self.assertRegex(card, r"\.gd-t:not\(\.gd-al\):checked~\.gk-any:checked~\.gwarn-any\{display:block\}")
        n = 0
        for value, title, sub in self.buttons(card):
            if value.startswith("approve_grant_any_") and not value.endswith("_always"):
                self.assertTrue(title.startswith("Approve everything for "), title)
                self.assertTrue(sub.startswith("everything with this credential, whatever its risk rating: web calls"),
                                sub)
                n += 1
        self.assertEqual(n, 4)
        self.assertIn("loud", re.search(r"<button class='btn approve go b\d+ loud'[^>]*value=approve_grant_any_client_5>",
                                        card).group(0))
        note = re.search(r"<p class='gnote gn-al-any'>(.*?)</p>", card).group(1)   # Always: its own warning
        self.assertIn("until you revoke it", note)

    def test_option_4_always_says_it_covers_scripts_the_broker_cannot_read(self):
        # review S2: an option 4 grant made from a web call also covers env scripts the broker cannot read
        self.http()
        warn = re.search(r"<p class=.gwarn gwarn-any.>(.*?)</p>", self.card(self.get("/")[1]), re.S).group(1)
        self.assertIn("commands whose script the broker cannot read", warn)
        self.grant_it()
        self.assertTrue(self.events("grant_created")[-1]["grant_covers_hidden_scripts"])

    def test_option_4_for_an_ssh_key_says_nothing_about_scripts(self):
        self.sign()
        card = self.card(self.get("/")[1])
        self.assertIn("gk-any", card)
        self.assertIn("gwarn-any", card)
        self.assertNotIn("cannot read", card)

    def test_high_risk_card_defaults_to_up_to_high_as_any_other(self):
        # Ryan, 2026-12-31: a request rated high is treated as any other: "up to high" is the default pick
        self.broker.summarizer = _Stub("x", "high")
        self.http()
        card = self.card(self.get("/")[1])
        self.assertIn("value=risk checked", card)
        self.assertNotRegex(card, r"name=g_dur id=[^ ]+-d-once value=once checked")
        self.assertIn(">Up to high</label>", card)
        self.assertIn("approve_grant_risk_client_5", card)
        self.assertIn("approve_grant_any_client_5", card)

    def test_ssh_sign_has_chips_and_a_disabled_always(self):
        self.sign()                         # no verified server: nothing to pin an Always to
        card = self.card(self.get("/")[1])
        self.assertIn(">5 min</label>", card)
        self.assertNotIn("_always", card)
        m = re.search(r"<span class='chip off'[^>]*>Always</span>", card)
        self.assertTrue(m)
        self.assertIn("data-tip='Always not offered: this login", m.group(0))
        self.assertLess(card.index("<span class=slbl>How long</span>"), m.start())   # a disabled How long choice
        self.assertNotIn(" title=", card[card.index("<div class=gcard"):])
        req = next(iter(self.broker._by_id.values()))
        self.assertEqual(self.broker.grant_kinds(req)[0], ["any"])          # unverified: only everything
        self.assertNotIn("name=rule_scope", card)

    def test_always_is_a_how_long_choice_with_the_same_kinds(self):
        rid = self.http()
        card = self.card(self.get("/")[1])
        self.assertRegex(card, r"name=g_dur id=[\w-]+-d-al value=always aria-label='Always'>")
        self.assertIn(">Always</label>", card)
        note = re.search(r"<p class='gnote gn-al-risk'>(.*?)</p>", card).group(1)
        self.assertIn("Always approve anything with this credential rated low or lower", note)
        titles = {v: t for v, t, _ in self.buttons(card)}
        self.assertEqual(titles["approve_grant_risk_client_always"], "Always allow")
        self.assertEqual(titles["approve_grant_any_client_always"], "Always approve everything")
        # an old form's rule_scope never makes it any client's
        code, loc, _ = self.decide(rid, "approve_grant_risk_client_always", form_extra={"rule_scope": "any"})
        self.assertEqual((code, loc), (303, "/?note=always"))
        made = [ev for ev in self.events("grant_created") if ev.get("kind") == "always"][-1]
        self.assertEqual((made["rule_client"], made["grant_kind"], made["expires_at"]),
                         (self.broker._by_id[rid].client["id"], "risk", None))

    def test_always_without_timed_grants(self):
        # timed grants off: How long is Once or Always, and Covers shows for Always
        self.broker.grants_cfg = {**self.broker.grants_cfg, "enabled": False}
        self.http()
        card = self.card(self.get("/")[1])
        self.assertIn("<div class='seg gcov'", card)
        vals = {v for v, _, _ in self.buttons(card)}
        self.assertEqual(vals, {"approve", "approve_grant_risk_client_always", "approve_grant_any_client_always"})
        self.assertNotIn("<select", card)

    def test_no_who_chips_when_only_this_client_is_possible(self):
        self.sign()                         # option 4 only: always this client, so there is nothing to choose
        card = self.card(self.get("/")[1])
        self.assertNotIn("gwho'", card)
        self.assertIn("approve_grant_any_client_5", card)
        self.assertNotIn("approve_grant_any_any_", card)

    def test_env_has_grant_chips_with_release_wording(self):
        self.create_env()
        card = self.card(self.get("/")[1])
        self.assertIn("<div class=gcard", card)
        self.assertIn("approve_grant_any_client_5", card)
        self.assertIn("releases the secret value to the requesting machine without asking", card)
        self.assertIn("run-with-secret", card)

    def test_nothing_to_set_is_one_approve_and_a_secondary_deny(self):
        self.broker.grants_cfg = {**self.broker.grants_cfg, "enabled": False}
        self.broker._auto_max = "none"                     # no Always either
        self.http()
        card = self.card(self.get("/")[1])
        self.assertNotIn("<div class=gcard", card)
        self.assertIn("<div class=ggo><button class='btn approve go1' name=decision value=approve>Approve</button>"
                      "<button class='btn deny2' name=decision value=deny>Deny</button></div>", card)

    def test_the_button_value_alone_names_the_grant(self):
        # the picker's radios (gk_pick, gm_pick, rule_scope) and an old grant_kind field never change what a grant
        # button grants: kind and minutes come from the pressed button's value, and it is for this client
        for kind in ("risk", "any"):
            self.broker.grants.revoke_all()          # so the last grant does not cover this request
            rid = self.http(path=f"/{kind}")
            noise = {"gk_pick": "any" if kind != "any" else "risk", "gm_pick": "60",
                     "grant_kind": "any" if kind == "risk" else "exact", "rule_scope": "any"}
            self.assertEqual(self.decide(rid, f"approve_grant_{kind}_client_15", form_extra=noise)[0], 303)
            self.broker._by_id[rid].done.wait(10)
            made = self.events("grant_created")[-1]
            self.assertEqual((made["id"], made["grant_kind"], made["grant_minutes"]), (rid, kind, 15))
            [g] = self.broker.active_grants()
            self.assertEqual(g["client"], self.broker._by_id[rid].client["id"], kind)

    def test_a_wider_who_than_the_kind_allows_is_refused(self):
        # every lasting choice is this client only; no card shows such a button, and the server never reads one
        rid = self.http()
        for bad in ("approve_grant_risk_any_15", "approve_grant_risk_any_always", "approve_grant_any_any_always",
                    "approve_grant_any_any_15", "approve_grant_risk_all_15", "approve_grant_risk_client_7",
                    "approve_grant_ceiling_client_15", "approve_grant_exact_client_15", "approve_grant_host_client_15",
                    "approve_grant_root_client_15", "approve_grant_bogus_client_15", "approve_grant_risk_client_",
                    "approve_grant_risk_client_forever"):
            self.assertIn(self.decide(rid, bad, form_extra={"rule_scope": "any"})[1], ("/?note=stale", "/?note=bad"), bad)
            self.assertEqual(self.broker._by_id[rid].status, "pending", bad)
        self.assertEqual(self.broker.active_grants(), [])

    def test_touch_targets_are_at_least_44px(self):
        page = self.get("/")[1]
        self.assertRegex(page, r"\.chip\.set\{[^}]*min-height:2\.75rem")
        self.assertRegex(page, r"\.ggo \.go\{[^}]*min-height:3rem")
        self.assertRegex(page, r"\.btn\.deny2\{[^}]*min-height:3rem")

    def test_markup_is_deterministic_for_a_fixed_state(self):
        self.http()
        strip = lambda c: re.sub(r"expires in \d+s|data-exp='\d+'", "", c)
        a = strip(self.card(self.get("/")[1]))
        b = strip(self.card(self.get("/")[1]))
        self.assertEqual(a, b)

    def test_names_are_escaped(self):
        self.broker.cfg["secrets"]["<b>x"] = dict(self.broker.cfg["secrets"]["svc"])
        self.create_env()
        r = next(iter(self.broker._by_id.values()))
        r.names = ["<b>x"]
        from secret_broker.broker import _approve_actions
        out = _approve_actions(self.broker, r)
        self.assertNotIn("<b>x", out)
        self.assertIn("&lt;b&gt;x", out)                 # the env release note names it

class RevokeAll(Base):
    """Review S7 (design 7.2): one button ends every timed grant, on the Policies tab and per client."""

    def post(self, form, user="alice", follow=True):
        class NoFollow(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *a, **k):
                return None
        op = urllib.request.build_opener(*([] if follow else [NoFollow]))
        try:
            return op.open(urllib.request.Request(
                self.abase + "/grants/revoke_all", data=urllib.parse.urlencode(form).encode(),
                headers={"X-authentik-username": user}, method="POST"), timeout=10).status
        except urllib.error.HTTPError as e:
            return e.code

    def test_the_policies_tab_revokes_every_grant_behind_csrf(self):
        self.assertNotIn("/grants/revoke_all", self.get("/policies")[1])          # nothing to revoke: no button
        self.grant_it()
        self.grant_it(("svc", "other"), method="POST")
        other_secret, other = self.enroll_agent("other-box")
        self.broker.grants.add(["svc"], 15, "any", "http", "alice", "dashboard", "r", client=other)
        self.assertIn("Revoke all 3 timed grants", self.get("/policies")[1])
        self.assertEqual(self.post({"csrf": "bad"}), 403)
        self.assertEqual(len(self.broker.active_grants()), 3)
        self.assertEqual(self.post({"csrf": self.broker.csrf_token("mallory")}, user="mallory"), 403)
        self.assertEqual(len(self.broker.active_grants()), 3)
        self.assertEqual(self.post({"csrf": self.broker.csrf_token("alice")}), 200)
        self.assertEqual(self.broker.active_grants(), [])
        self.assertEqual(len([e for e in self.events("grant_revoked") if e.get("revoke_all")]), 3)
        (ev,) = self.events("grants_revoked_all")
        self.assertEqual((ev["count"], ev["revoked_by"], ev.get("rule_client")), (3, "alice", None))
        self.assertNotIn("/grants/revoke_all", self.get("/policies")[1])

    def test_a_client_row_revokes_only_that_clients_grants(self):
        self.grant_it()
        _, other = self.enroll_agent("other-box")
        self.broker.grants.add(["svc"], 15, "any", "http", "alice", "dashboard", "r", client=other)
        _, page = self.get("/clients")
        self.assertIn("Revoke all 1 timed approval for test-agent", page)
        self.assertIn("Revoke all 1 timed approval for other-box", page)
        self.assertEqual(self.post({"client": self.agent_id, "back": "clients", "csrf": "bad"}), 403)
        self.assertEqual(len(self.broker.active_grants()), 2)
        self.assertEqual(self.post({"client": self.agent_id, "back": "clients",
                                    "csrf": self.broker.csrf_token("alice")}, follow=False), 303)
        self.assertEqual([g["client"] for g in self.broker.active_grants()], [other])
        self.assertEqual(self.events("grants_revoked_all")[0]["rule_client"], self.agent_id)


class Pages(Base):
    grants_cfg = {"durations": [10, 60, 120], "max_minutes": 120}     # an older config: 120 is dropped

    def test_policies_empty_then_listed_with_revoke(self):
        _, pol = self.get("/credentials/svc?tab=policies")
        self.assertIn("No standing approvals", pol)
        self.assertIn("Standing approvals", pol)
        self.assertNotIn("Active grants", pol)
        self.assertNotIn("Always allowed", pol)
        self.grant_it(minutes=60, kind="risk")
        _, pol = self.get("/credentials/svc?tab=policies")              # a one-credential grant lives on that page
        self.assertIn("data-gexp", pol)
        self.assertIn("/grants/revoke", pol)
        self.assertIn("anything with this credential rated low or lower", pol)
        self.assertRegex(pol, r"<time data-gexp='\d+'>in (59|60) min</time>")
        self.assertIn("No policy covers more than one credential.", self.get("/policies")[1])
        self.grant_it(("svc", "other"), 10, method="POST", kind="any")
        _, tab = self.get("/policies")                                  # a two-credential grant lives on the Policies tab
        self.assertIn("<b><a class=clink href='/credentials/other?tab=policies'>other</a>, "
                      "<a class=clink href='/credentials/svc?tab=policies'>svc</a></b>", tab)
        self.assertIn("everything with these credentials", tab)
        self.assertNotIn("everything with these credentials", self.get("/credentials/svc?tab=policies")[1])
        gid = next(g["id"] for g in self.broker.active_grants() if g["kind"] == "risk")
        form = {"grant": gid, "csrf": "bad"}
        def post(form):
            try:
                return urllib.request.urlopen(urllib.request.Request(
                    self.abase + "/grants/revoke", data=urllib.parse.urlencode(form).encode(),
                    headers=H, method="POST"), timeout=10).status
            except urllib.error.HTTPError as e:
                return e.code
        self.assertEqual(post(form), 403)
        self.assertEqual(len(self.broker.active_grants()), 2)
        self.assertEqual(post({"grant": gid, "csrf": self.broker.csrf_token("alice")}), 200)
        self.assertEqual([g["kind"] for g in self.broker.active_grants()], ["any"])
        self.assertEqual(self.get("/policies", "mallory")[0], 403)

    def test_settings_line_and_card_durations(self):
        _, s = self.get("/settings")
        self.assertIn("Standing approvals: timed grants (no ceiling) 10/60 min (risk, any); Always on (risk, any; older standing approvals up to low risk", s)
        self.http()
        _, page = self.get("/")
        self.assertIn(">1 hr</label>", page)
        self.assertNotIn(">2 hr</label>", page)
        self.assertIn(">10 min</label>", page)

    def test_creator_name_is_escaped(self):
        self.broker.grants.add(["svc"], 5, "any", "*", "<script>x</script>", "dashboard", "r", origin="http")
        self.broker.grants.add(["svc", "other"], 5, "ceiling", "http", "<script>x</script>", "dashboard", "r",
                               max_risk="low")
        for path in ("/credentials/svc?tab=policies", "/policies"):
            _, pol = self.get(path)
            self.assertNotIn("<script>x", pol, path)
            self.assertIn("&lt;script&gt;", pol, path)


class NoLeak(Base):
    def test_agent_surfaces_do_not_reveal_grants(self):
        self.grant_it()
        for path in ("/v1/secrets", "/v1/secrets?host=127.0.0.1", "/v1/status"):
            code, body = self.api("GET", path)
            self.assertEqual(code, 200, path)
            self.assertIn("{", body, path)             # a real answer, so the absence below means something
            self.assertNotIn("grant", body, path)      # not even whether grants are enabled (approval policy)
            self.assertNotIn("expires", body, path)
        # the poll result of a grant-approved request looks like any other approval
        rid = self.http(path="/z")
        got = self.result(rid)
        self.assertNotIn("grant", json.dumps(got))


if __name__ == "__main__":
    unittest.main()
