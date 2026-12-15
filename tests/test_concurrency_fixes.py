"""Regression tests for concurrency, deadlock, and state-machine fixes (F1-F10)."""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import hashlib
import os
import secrets
import socket
import sys
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import test_e2e as t  # noqa: E402

from secret_broker import (  # noqa: E402
    clients as clients_mod,
    crededitor,
    keyprovider,
    notify,
    planflow,
    plans as plans_mod,
    sessions as sessions_mod,
    wssessions as ws_mod,
)
from secret_broker.notify import FakeNotifier, NotifyError  # noqa: E402


class _StubSummarizer:
    """Minimal summarizer with a vault-backed VaultKey so Broker._internal_secrets() runs."""

    def __init__(self, key_name="sumkey"):
        self.key_providers = (keyprovider.VaultKey(key_name, "SUM_KEY"),)

    def summarize(self, *a, **k):
        return None

    def rate(self, *a, **k):
        return None


class _FakeWsConn:
    """Minimal WsSession conn stub for exercising sweep_sessions() with an open WS session."""

    frames_in = 0
    bytes_in = 0
    frame_started = None
    msg_started = None

    class _T:
        def close(self, *a, **k):
            pass

    def __init__(self):
        self.t = self._T()

    def close_frame(self, code):
        return b""

    def write(self, op, data):
        pass


class _HookNotifier(FakeNotifier):
    """Notifier leaf that blocks in send() until released, then optionally raises NotifyError."""

    def __init__(self, type_name="telegram", fail=False):
        super().__init__(type_name=type_name)
        self.fail = fail
        self.in_send = threading.Event()
        self.release_send = threading.Event()
        self.resolved_calls = []

    def send(self, n):
        self.in_send.set()
        if not self.release_send.wait(5):
            raise AssertionError("send() gate timed out")
        if self.fail:
            raise NotifyError("down")
        self.sent.append(n)

    def resolved(self, n, status):
        self.resolved_calls.append((n.rid, status))


def _enroll_client(broker, name="agent1", secret="asb_c_" + "a" * 32):
    h = clients_mod.hash_secret(secret)
    code, out = broker.enroll_submit({"name": name, "hash": h, "claim": "u@h"}, "127.0.0.1")
    assert code == 202, (code, out)
    st, _ = broker.decide_enrollment(out["id"], "approve", name, "alice")
    assert st == "approved", st
    view, why = broker.clients.authenticate(secret, None)
    assert view is not None, why
    return view


class F1LockOrderTests(t.Harness):
    """F1: Broker._cfg_lock self-deadlock and AB-BA lock-order cycles."""

    decision = None

    def tweak(self, cfg):
        cfg["secrets"]["svc"]["allowed_hosts"] = ["127.0.0.1", "localhost"]
        cfg["plans"] = {"enabled": True, "allow_legacy": True}
        cfg["sessions"] = {"enabled": True}
        cfg["ws_sessions"] = {"enabled": True}
        cfg["timed_grants"] = {"enabled": True, "durations": [15], "max_minutes": 60}
        cfg["plans"] = {"enabled": True, "allow_legacy": True}
        cfg["ws_sessions"] = {"enabled": True}

    def setUp(self):
        super().setUp()
        self.broker.backend.put("SumKeyItem", "password", "S3CR3T-SUM-KEY", create=True, meta={
            "name": "sumkey", "vars": {"SUM_KEY": {"field": "password"}}, "allowed_hosts": [],
        })
        self.broker.backend.put("WsOtherItem", "password", "S3CR3T-WS-VALUE", create=True, meta={
            "name": "wsother", "vars": {"WS_TOK": {"field": "password"}},
            "allowed_hosts": ["127.0.0.1"], "ws": {"handshake": "home-assistant"},
        })
        self.broker._refresh_if(0)
        self.broker.summarizer = _StubSummarizer("sumkey")
        # Positive control: confirm _internal_secrets recognizes sumkey.
        self.assertIn("sumkey", self.broker.internal_snapshot())

    def test_f1_rename_and_delete_do_not_self_deadlock_with_open_ws_and_summary_key(self):
        # Register an open WsSession on an unrelated credential so sweep_sessions()
        # exercises _ws_scope_ok -> _internal_hit -> _internal_secrets().
        b = self.broker
        sc = b.cfg["secrets"]["wsother"]
        caps = {"max_frames": 10, "max_bytes": 4096, "max_frame": 1024, "idle_s": 60,
                "recv_queue_frames": 10, "recv_queue_bytes": 4096}
        ws = ws_mod.WsSession(
            "ws-sid-canary-1234567890", "ws-sid-c", {"id": "legacy", "name": "legacy", "legacy": True},
            "wsother", "127.0.0.1:443", 300, caps, b.sessions_clock(), "alice",
            lambda: b.sessions_clock(), _FakeWsConn(), ["S3CR3T-WS-VALUE"],
        )
        ws.sig = b._ws_sig(sc)
        with b._sess_lock:
            b._sess[b._skey(ws.id)] = ws

        # Positive control: active_sessions sees the open WS session.
        self.assertEqual(len(b.active_sessions()), 1)

        sha = crededitor.digest(b.credential_stored_meta("svc"))
        res_box = {}

        def do_rename():
            res_box["rename"] = b.rename_credential("svc", "svc2", sha, "alice")

        th = threading.Thread(target=do_rename, daemon=True)
        th.start()
        th.join(5)
        self.assertFalse(th.is_alive(), "rename_credential deadlocked with open WS session + summary key")
        self.assertEqual(res_box["rename"]["status"], "renamed")
        self.assertIn("svc2", b.cfg["secrets"])

        def do_delete():
            res_box["delete"] = b.delete_credential("svc2", "svc2", "alice")

        th2 = threading.Thread(target=do_delete, daemon=True)
        th2.start()
        th2.join(5)
        self.assertFalse(th2.is_alive(), "delete_credential deadlocked with open WS session + summary key")
        self.assertEqual(res_box["delete"]["status"], "deleted")
        self.assertNotIn("svc2", b.cfg["secrets"])

    def test_f1_rename_and_plan_try_use_do_not_abba_deadlock(self):
        # Force PlanStore.try_use (holding plans._lock -> _plan_live -> _internal_secrets)
        # to overlap with rename_credential (credential_bindings -> active_plans -> plans._lock).
        b = self.broker
        raw = {
            "v": 1, "task": "read check", "ttl_seconds": 300,
            "rules": [{
                "secret": "svc", "method": "GET", "host": "127.0.0.1", "port": 443,
                "scheme": "https", "path_prefix": "/ok", "max_uses": 2,
            }],
        }
        req = b.submit_plan(raw, "agent@host")
        code, _ = b.decide_plan("approve_confirmed", "alice", rid=req.id, granted_s=300)
        self.assertEqual(code, 200)
        b.wait(req.id, 5)
        self.assertEqual(req.status, "approved")

        in_plan_live = threading.Event()
        release_plan_live = threading.Event()
        orig_plan_live = b._plan_live

        def slow_plan_live(name):
            in_plan_live.set()
            release_plan_live.wait(5)
            return orig_plan_live(name)

        b._plan_live = slow_plan_live
        out = {}

        def run_try_use():
            frozen = plans_mod.freeze({"method": "GET", "url": "https://127.0.0.1:443/ok", "headers": {}})
            m = b.plans.try_use("legacy", req.plan_id, ["svc"], frozen, b._plan_live, b.plan_client_ok, b.plans_cfg)
            if isinstance(m, plans_mod.Match):
                m.release()
            out["match"] = type(m).__name__

        def run_rename():
            sha = crededitor.digest(b.credential_stored_meta("svc"))
            out["rename"] = b.rename_credential("svc", "svc_renamed", sha, "alice")

        in_bindings = threading.Event()
        orig_bindings = b.credential_bindings

        def tracked_bindings(name):
            in_bindings.set()
            return orig_bindings(name)

        b.credential_bindings = tracked_bindings

        t1 = threading.Thread(target=run_try_use, daemon=True)
        t1.start()
        self.assertTrue(in_plan_live.wait(5))

        t2 = threading.Thread(target=run_rename, daemon=True)
        t2.start()
        # Wait until t2 enters credential_bindings so t1 (holding plans._lock) and t2 overlap deterministically.
        self.assertTrue(in_bindings.wait(5))
        release_plan_live.set()

        t1.join(5)
        t2.join(5)
        self.assertFalse(t1.is_alive(), "PlanStore.try_use deadlocked")
        self.assertFalse(t2.is_alive(), "rename_credential deadlocked")
        self.assertEqual(out["match"], "Match")
        # Rename must be refused because the active plan is bound to svc.
        self.assertEqual(out["rename"]["status"], "refused")
        self.assertEqual(out["rename"]["reason"], "bound")


class F2F9PresenceReleaseRaceTests(t.Harness):
    """F2 & F9: _release_held failure/success racing human approval in 'deciding'."""

    decision = None

    def tweak(self, cfg):
        cfg["notify_presence"] = {"enabled": True, "ttl_s": 25, "fallback_s": 10, "transports": ["telegram"]}
        cfg["plans"] = {"enabled": True, "allow_legacy": True}
        cfg["store"] = {"create": "prompt"}

    def setUp(self):
        super().setUp()
        self.now = time.time()
        self.broker.presence_clock = lambda: self.now
        self.broker._presence_autostart = False

    def test_f2_presence_release_failure_does_not_clobber_deciding_store_request(self):
        b = self.broker
        leaf = _HookNotifier(type_name="telegram", fail=True)
        b.notifier = notify.MultiNotifier([leaf])
        b.presence.beat("alice", True, "tab1")

        req = b.create("store", ["newcred"], {
            "op": "create", "value": "S3CR3T-STORE-CANARY",
            "allowed_hosts": ["api.example.com"], "var": "API_KEY",
        }, "agent@host")
        self.assertIn(req.id, b._held)

        # Trigger presence fallback release on a background thread; it pauses inside send_to.
        self.now += 20
        tick_thread = threading.Thread(target=b.presence_tick, daemon=True)
        tick_thread.start()
        self.assertTrue(leaf.in_send.wait(5))

        # Pause _store while req.status == "deciding" so _release_held's failure lands mid-write.
        in_store = threading.Event()
        release_store = threading.Event()
        orig_store = b._store
        seen_value = {}

        def slow_store(r):
            in_store.set()
            release_store.wait(5)
            seen_value["val"] = r.spec["value"]
            return orig_store(r)

        b._store = slow_store
        code, _ = b.decide_via("dashboard", req.id, "approve", "alice")
        self.assertEqual(code, 200)
        self.assertTrue(in_store.wait(5))
        self.assertEqual(req.status, "deciding")

        # Let _release_held fail with NotifyError while _store is blocked in "deciding".
        leaf.release_send.set()
        tick_thread.join(5)
        self.assertFalse(tick_thread.is_alive())
        # Must NOT have clobbered status to "failed" or wiped req.spec["value"]!
        self.assertEqual(req.status, "deciding")
        self.assertEqual(req.spec["value"], "S3CR3T-STORE-CANARY")

        release_store.set()
        b.wait(req.id, 5)
        self.assertEqual(req.status, "approved")
        self.assertEqual(seen_value["val"], "S3CR3T-STORE-CANARY")
        self.assertIn("newcred", b.cfg["secrets"])

    def test_f2_presence_release_failure_does_not_clobber_deciding_plan(self):
        b = self.broker
        leaf = _HookNotifier(type_name="telegram", fail=True)
        b.notifier = notify.MultiNotifier([leaf])
        b.presence.beat("alice", True, "tab1")

        req = b.submit_plan({
            "v": 1, "task": "check", "ttl_seconds": 300,
            "rules": [{
                "secret": "svc", "method": "GET", "host": "127.0.0.1", "port": 443,
                "scheme": "https", "path_prefix": "/p", "max_uses": 1,
            }],
        }, "agent@host")
        self.assertIn(req.id, b._held)

        self.now += 20
        tick_thread = threading.Thread(target=b.presence_tick, daemon=True)
        tick_thread.start()
        self.assertTrue(leaf.in_send.wait(5))

        in_activate = threading.Event()
        release_activate = threading.Event()
        orig_activate = b._plan_activate

        def slow_activate(r, who):
            in_activate.set()
            release_activate.wait(5)
            return orig_activate(r, who)

        b._plan_activate = slow_activate
        code, _ = b.decide_plan("approve_confirmed", "alice", rid=req.id, granted_s=300)
        self.assertEqual(code, 200)
        self.assertTrue(in_activate.wait(5))

        leaf.release_send.set()
        tick_thread.join(5)
        self.assertEqual(req.status, "deciding")

        release_activate.set()
        b.wait(req.id, 5)
        self.assertEqual(req.status, "approved")
        self.assertEqual(b.plans.get_view(req.plan_id)["state"], "active")

    def test_f9_presence_release_success_resolves_leaves_while_deciding(self):
        b = self.broker
        leaf = _HookNotifier(type_name="telegram", fail=False)
        b.notifier = notify.MultiNotifier([leaf])
        b.presence.beat("alice", True, "tab1")

        req = b.create("env", ["svc"], {"argv": ["echo", "hi"]}, "agent@host")
        self.assertIn(req.id, b._held)

        self.now += 20
        tick_thread = threading.Thread(target=b.presence_tick, daemon=True)
        tick_thread.start()
        self.assertTrue(leaf.in_send.wait(5))

        # Keep _release blocked so req.status remains "deciding" when send_to completes.
        in_release = threading.Event()
        release_go = threading.Event()
        orig_release = b._release

        def slow_release(r):
            in_release.set()
            release_go.wait(5)
            return orig_release(r)

        b._release = slow_release
        code, _ = b.decide_via("dashboard", req.id, "approve", "alice")
        self.assertEqual(code, 200)
        self.assertTrue(in_release.wait(5))
        self.assertEqual(req.status, "deciding")
        # resolved() must not have fired prematurely while send_to was still in flight.
        self.assertEqual(leaf.resolved_calls, [])

        # Complete send_to while req.status is still "deciding": leaves MUST be resolved!
        leaf.release_send.set()
        tick_thread.join(5)
        self.assertEqual(len(leaf.sent), 1)
        self.assertEqual(leaf.resolved_calls, [(req.id, "approved")])

        release_go.set()
        b.wait(req.id, 5)
        self.assertEqual(req.status, "approved")

    def test_f9_overlapping_notify_job_and_release_held_resolves_each_leaf_once(self):
        # Should-fix #2: When _notify_job (rest=[webpush]) and _release_held (held=[telegram])
        # overlap and approval arrives while both are in flight, neither order may call
        # telegram.resolved() prematurely or twice.
        for notify_finishes_first in (True, False):
            with self.subTest(notify_finishes_first=notify_finishes_first):
                b = self.broker
                self.now = time.time()
                webpush = _HookNotifier(type_name="webpush", fail=False)
                telegram = _HookNotifier(type_name="telegram", fail=False)
                b.notifier = notify.MultiNotifier([webpush, telegram])
                b.presence.beat("alice", True, "tab1")

                req = b.create("env", ["svc"], {"argv": ["echo", "overlap"]}, "agent@host")
                self.assertIn(req.id, b._held)
                self.assertTrue(webpush.in_send.wait(5))

                # Trigger presence fallback release so telegram.send() overlaps with webpush.send().
                self.now += 20
                tick_thread = threading.Thread(target=b.presence_tick, daemon=True)
                tick_thread.start()
                self.assertTrue(telegram.in_send.wait(5))

                # Approve while BOTH webpush and telegram are mid-send.
                code, _ = b.decide_via("dashboard", req.id, "approve", "alice")
                self.assertEqual(code, 200)
                b.wait(req.id, 5)
                self.assertEqual(req.status, "approved")
                self.assertEqual(webpush.resolved_calls, [])
                self.assertEqual(telegram.resolved_calls, [])

                if notify_finishes_first:
                    # webpush finishes first while telegram is still inside send():
                    # webpush resolves now; telegram MUST NOT resolve until its send() returns.
                    webpush.release_send.set()
                    b.flush_notifications(5)
                    self.assertEqual(webpush.resolved_calls, [(req.id, "approved")])
                    self.assertEqual(telegram.resolved_calls, [])

                    telegram.release_send.set()
                    tick_thread.join(5)
                    self.assertFalse(tick_thread.is_alive())
                else:
                    # telegram (_release_held) finishes first while webpush is still inside send():
                    # telegram resolves once; when webpush finishes it MUST NOT resolve telegram again.
                    telegram.release_send.set()
                    tick_thread.join(5)
                    self.assertFalse(tick_thread.is_alive())
                    self.assertEqual(telegram.resolved_calls, [(req.id, "approved")])
                    self.assertEqual(webpush.resolved_calls, [])

                    webpush.release_send.set()
                    b.flush_notifications(5)

                self.assertEqual(len(webpush.sent), 1)
                self.assertEqual(len(telegram.sent), 1)
                self.assertEqual(webpush.resolved_calls, [(req.id, "approved")])
                self.assertEqual(telegram.resolved_calls, [(req.id, "approved")])


class F3RevocationRaceTests(t.Harness):
    """F3: Revoked client cannot mint grants/standing/SSH rules or mutate vault after claim."""

    decision = None

    def tweak(self, cfg):
        cfg["timed_grants"] = {"enabled": True, "durations": [15], "max_minutes": 60}
        cfg["enrollment"] = {"enabled": True, "ttl_s": 300, "max_pending": 5}
        cfg["credential_requests"] = {"enabled": True}
        cfg["guidance_proposals"] = {"enabled": True, "write_spacing_s": 0}
        cfg["ws_sessions"] = {"enabled": True}

    def test_f3_revoked_client_cannot_mint_grant_or_always_after_claim(self):
        b = self.broker
        cli = _enroll_client(b, "agent-rev")
        req = b.create("env", ["svc"], {"argv": ["true"]}, "agent@host", client=cli)

        # Simulate revocation landing right after decide_via claimed req.status = "deciding"
        # and before _grant_create / _always_create run.
        orig_audit = b.audit
        revoked_once = []

        def revoke_on_decided(event, r, **extra):
            orig_audit(event, r, **extra)
            if event == "decided" and not revoked_once:
                revoked_once.append(True)
                b.revoke_client(cli["id"], "alice")

        b.audit = revoke_on_decided
        code, _ = b.decide_via("dashboard", req.id, "approve", "alice",
                               always=True, grant_minutes=15, rule_scope="any")
        self.assertEqual(code, 200)
        self.assertTrue(revoked_once)
        self.assertEqual(b.active_grants(), [])
        self.assertEqual(b.cfg["secrets"]["svc"].get("standing") or [], [])
        self.assertEqual(req.status, "denied")

    def test_f3_direct_grant_and_always_helpers_refuse_revoked_client_under_lock(self):
        b = self.broker
        cli = _enroll_client(b, "agent-rev2")
        req = b.create("http", ["svc"], {
            "method": "GET", "url": "https://127.0.0.1/ok", "headers": {},
        }, "agent@host", client=cli)
        req.risk = {"level": "low", "model": "stub", "reasons": []}
        # Positive control: before revocation, both Always and timed grant are eligible.
        self.assertTrue(b.always_allow_eligibility(req)[0])
        self.assertTrue(b.grant_eligibility(req)[0])
        b.revoke_client(cli["id"], "alice")

        who = {"via": "user", "approver": "alice", "channel": "dashboard"}
        b._grant_create(req, 15, "alice", "dashboard", who, rule_scope="any")
        b._always_create(req, "alice", "dashboard", who, rule_scope="any")
        self.assertEqual(b.active_grants(), [])
        self.assertEqual(b.cfg["secrets"]["svc"].get("standing") or [], [])
        self.assertEqual(req.always, "not applied: this client was revoked")

    def test_f3_release_and_finish_checks_client_active_for_credential_rules_and_guidance(self):
        b = self.broker
        cli = _enroll_client(b, "agent-rev3")
        who = {"via": "user", "approver": "alice", "channel": "dashboard"}

        # 1) guidance proposal
        req_g = b.create("guidance", ["svc"], {
            "entries": [{"name": "svc", "text": "only read operations"}],
        }, "agent@host", client=cli)
        # 2) rules proposal
        req_r = b.create("rules", [], {"proposal": {
            "rules": [{"name": "get-ok", "secret": "svc", "mode": "http",
                       "methods": ["GET"], "host": "127.0.0.1", "path_prefix": "/ok", "expiry": "30"}],
        }}, "agent@host", client=cli)
        # 3) credential request
        req_c = b.create("credential", ["newsvc"], {
            "kind": "token", "allowed_hosts": ["api.example.com"], "var": "NEW_TOK",
            "purpose": "test credential",
        }, "agent@host", client=cli)

        with b._lock:
            for r in (req_g, req_r, req_c):
                r.status = "deciding"
            req_g.apply = frozenset({0})
            req_r.apply = frozenset({0})
            req_c.spec["final"] = {"name": "newsvc", "vars": {"NEW_TOK": {"field": "password"}},
                                   "allowed_hosts": ["api.example.com"]}
            req_c.spec["secret"] = {"NEW_TOK": "S3CR3T-CREDREQ-VAL"}

        b.revoke_client(cli["id"], "alice")
        for r in (req_g, req_r, req_c):
            b._release_and_finish(r, who)
            self.assertEqual(r.status, "failed")
            self.assertEqual(r.error, "this client was revoked")
        self.assertIsNone(b.cfg["secrets"]["svc"].get("guidance"))
        self.assertEqual(b.cfg["secrets"]["svc"].get("auto_rules") or [], [])
        self.assertNotIn("newsvc", b.cfg["secrets"])

    def test_f3_ws_allow_type_always_rechecks_client_active_under_cfg_lock(self):
        b = self.broker
        b.backend.put("WsRevItem", "password", "S3CR3T-WS-REV", create=True, meta={
            "name": "wsrev", "vars": {"WS_TOK": {"field": "password"}},
            "allowed_hosts": ["127.0.0.1"], "ws": {"handshake": "home-assistant", "allow_send": ["ping"]},
        })
        b._refresh_if(0)
        cli = _enroll_client(b, "agent-wsrev")
        req = b._enqueue_request("ws_message", ["wsrev"], {"type": "reboot"}, "agent@host", 60, None, cli)
        with b._lock:
            req.status = "deciding"     # as in decide_via when _ws_allow_type_always runs
        who = {"via": "user", "approver": "alice", "channel": "dashboard"}

        # Revoke client right after ws_allow_change's unlocked credential_stored_meta read,
        # before set_credential_meta acquires _cfg_lock.
        orig_stored = b.credential_stored_meta
        revoked_once = []

        def revoke_after_read(name):
            meta = orig_stored(name)
            if not revoked_once:
                revoked_once.append(True)
                b.revoke_client(cli["id"], "alice")
            return meta

        b.credential_stored_meta = revoke_after_read
        b._ws_allow_type_always(req, "alice", "dashboard", who)
        self.assertTrue(revoked_once)
        self.assertIn("revoked", req.always.lower())
        self.assertEqual(b.cfg["secrets"]["wsrev"]["_meta"]["ws"]["allow_send"], ["ping"])

    def test_f3_rules_and_guidance_proposals_recheck_client_under_lock(self):
        b = self.broker
        cli = _enroll_client(b, "agent-prop-rev")
        who = {"via": "user", "approver": "alice", "approver_peer": None, "approver_ip": None, "channel": "dashboard"}

        # Rules proposal carrying a global (*) auto_rule, a readonly exec entry, and a guidance entry.
        req = b.create("rules", [], {"proposal": {
            "rules": [{"name": "any-get", "secret": "svc", "mode": "http",
                       "methods": ["GET"], "host": "127.0.0.1", "path_prefix": "/p", "expiry": "30"}],
            "exec_readonly": [{"entry": "qm list", "expiry": "30"}],
            "guidance": [{"name": "svc", "text": "safe read-only calls"}],
        }}, "agent@host", client=cli)
        with b._lock:
            req.status = "deciding"
        req.apply = frozenset(range(len(req.spec["entries"])))

        # Revoke client AFTER _release_and_finish's outer check (inside _apply_rules_proposal).
        b.revoke_client(cli["id"], "alice")
        res = b._apply_rules_proposal(req, who)
        self.assertEqual(res["applied"], [])
        self.assertEqual(len(res["failed"]), 3)
        self.assertEqual(len(req.gclasses), 3)
        self.assertTrue(all(v == "revoked" for v in req.gclasses.values()))
        self.assertEqual(b.cfg["secrets"]["svc"].get("auto_rules") or [], [])
        self.assertIsNone(b.cfg["secrets"]["svc"].get("guidance"))
        self.assertNotIn("qm list", b.readonly_store.entries())

        # Standalone guidance proposal revoked right before _guidance_attempt acquires _cfg_lock.
        cli2 = _enroll_client(b, "agent-guid-rev", secret="asb_c_" + "b" * 32)
        req2 = b.create("guidance", ["svc"], {
            "entries": [{"name": "svc", "text": "only read calls"}],
        }, "agent@host", client=cli2)
        with b._lock:
            req2.status = "deciding"
        req2.apply = frozenset({0})
        b.revoke_client(cli2["id"], "alice")
        res2 = b._apply_proposal(req2, who)
        self.assertEqual(res2["applied"], [])
        self.assertEqual(res2["failed"], ["svc"])
        self.assertEqual(req2.gclasses["svc"], "revoked")
        self.assertIsNone(b.cfg["secrets"]["svc"].get("guidance"))

    def test_f3_add_ssh_rule_and_add_auto_rule_refuse_revoked_client_with_clear_message(self):
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519
        from secret_broker import sshkey

        b = self.broker
        key = ed25519.Ed25519PrivateKey.generate()
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.OpenSSH,
            serialization.NoEncryption(),
        ).decode()
        pub = sshkey.public_line(sshkey.load_private(pem))
        b.backend.put(
            "SshKey", "private_key", pem, create=True,
            meta={"name": "sshk", "ssh": True, "allowed_hosts": [],
                  "vars": {"KEY": {"item": "SshKey", "field": "private_key"}},
                  "ssh_public_key": pub},
        )
        b._refresh_if(0)
        cli = _enroll_client(b, "agent-ssh-rev")
        fp = "SHA256:" + "A" * 43

        # Revoke between add_ssh_rule's pre-check and _add_rule's _cfg_lock check (Nit #1).
        orig_add_rule = b._add_rule

        def revoke_before_lock(*a, **k):
            b.revoke_client(cli["id"], "alice")
            return orig_add_rule(*a, **k)

        b._add_rule = revoke_before_lock
        res = b.add_ssh_rule("sshk", fp, "deploy", "30", True, "alice", client=cli["id"])
        self.assertEqual(res["status"], "refused")
        self.assertIn("enrolled client", res["message"])
        self.assertNotIn("vault backend", res["message"])
        self.assertEqual(b.cfg["secrets"]["sshk"].get("ssh_rules") or [], [])

        # Also test add_auto_rule refusing a revoked client under _cfg_lock.
        cli2 = _enroll_client(b, "agent-auto-rev", secret="asb_c_" + "c" * 32)
        b.revoke_client(cli2["id"], "alice")
        res2 = b.add_auto_rule("svc", {
            "name": "r1", "mode": "http", "clients": [],
            "methods": ["GET"], "host": "127.0.0.1", "path_prefix": "/ok",
        }, "30", True, "alice", req_client=cli2["id"])
        self.assertEqual(res2["status"], "refused")
        self.assertEqual(b.cfg["secrets"]["svc"].get("auto_rules") or [], [])

    def test_f3_decide_via_does_not_emit_approved_notification_if_revoked_during_rule_creation(self):
        b = self.broker
        cli = _enroll_client(b, "agent-nit2")
        leaf = _HookNotifier(type_name="telegram", fail=False)
        leaf.release_send.set()
        b.notifier = notify.MultiNotifier([leaf])
        req = b.create("http", ["svc"], {
            "method": "GET", "url": "https://127.0.0.1/ok", "headers": {},
        }, "agent@host", client=cli)
        b.flush_notifications(5)
        self.assertEqual(len(leaf.sent), 1)

        # Revoke inside _always_create (after line 4859 check, before _resolved("approved")).
        orig_always = b._always_create

        def revoke_during_always(*a, **k):
            b.revoke_client(cli["id"], "alice")
            return orig_always(*a, **k)

        b._always_create = revoke_during_always
        code, _ = b.decide_via("dashboard", req.id, "approve", "alice", always=True, rule_scope="any")
        self.assertEqual(code, 200)
        b.flush_notifications(5)
        self.assertEqual(req.status, "denied")
        self.assertEqual(b.cfg["secrets"]["svc"].get("standing") or [], [])
        self.assertEqual(leaf.resolved_calls, [(req.id, "denied")])


class F4WsHoldInitRaceTests(t.Harness):
    """F4: _ws_hold attaches ws_frame/ws_session/risk and keeps routing=True until _push."""

    decision = None

    def tweak(self, cfg):
        cfg["ws_sessions"] = {"enabled": True}

    def setUp(self):
        super().setUp()
        self.broker.backend.put("WsItem", "password", "S3CR3T-WS-HOLD", create=True, meta={
            "name": "ws", "vars": {"WS_TOK": {"field": "password"}},
            "allowed_hosts": ["127.0.0.1"], "ws": {"handshake": "home-assistant", "allow_send": ["ping"]},
        })
        self.broker._refresh_if(0)

    def _make_ws(self):
        b = self.broker
        sc = b.cfg["secrets"]["ws"]
        caps = {"max_frames": 10, "max_bytes": 4096, "max_frame": 1024, "idle_s": 60,
                "recv_queue_frames": 10, "recv_queue_bytes": 4096}
        sid = secrets.token_urlsafe(24)
        ws = ws_mod.WsSession(
            sid, sid[:8], {"id": "legacy", "name": "legacy", "legacy": True},
            "ws", "127.0.0.1:443", 300, caps, b.sessions_clock(), "alice",
            lambda: b.sessions_clock(), _FakeWsConn(), ["S3CR3T-WS-HOLD"],
        )
        ws.sig = b._ws_sig(sc)
        with b._sess_lock:
            b._sess[b._skey(ws.id)] = ws
        return ws

    def test_f4_ws_hold_sets_fields_before_publish_so_early_deny_records_denied_type(self):
        b = self.broker
        ws = self._make_ws()
        orig_enqueue = b._enqueue_request
        observed = {}

        def intercept_enqueue(*a, **k):
            req = orig_enqueue(*a, **k)
            # Right after _enqueue_request puts req in _by_id, fields MUST already be set
            # and req.routing MUST still be True so pending() hides it until _push.
            observed["routing_at_enqueue"] = req.routing
            observed["has_session"] = getattr(req, "ws_session", None) is ws
            observed["has_frame"] = getattr(req, "ws_frame", None) == '{"type":"reboot"}'
            observed["has_risk"] = req.risk is not None
            # Even if a caller decides req immediately at this instant, deny records denied_types!
            code, _ = b.decide_via("dashboard", req.id, "deny", "alice")
            observed["deny_code"] = code
            return req

        b._enqueue_request = intercept_enqueue
        out = b.ws_send(ws.id, '{"type":"reboot"}', {"id": "legacy", "name": "legacy", "legacy": True})
        self.assertEqual(out["status"], "pending")
        self.assertTrue(observed["routing_at_enqueue"])
        self.assertTrue(observed["has_session"])
        self.assertTrue(observed["has_frame"])
        self.assertTrue(observed["has_risk"])
        self.assertEqual(observed["deny_code"], 200)
        self.assertIn("reboot", ws.denied_types)
        self.assertEqual(ws.free_refusals, 1)


class F5SessionOpenDisableRaceTests(t.Harness):
    """F5: HTTP _session_open re-checks clients.is_active(cid) under _sess_lock."""

    decision = None

    def tweak(self, cfg):
        cfg["sessions"] = {"enabled": True}
        cfg["enrollment"] = {"enabled": True, "ttl_s": 300, "max_pending": 5}

    def test_f5_http_session_open_races_disable_client_leaves_no_zombie_session(self):
        b = self.broker
        cli = _enroll_client(b, "agent-sess")
        req = b.create("session", ["svc"], {
            "hosts": ["127.0.0.1"], "methods": ["GET"], "ttl_s": 120, "max_calls": 5, "purpose": "test",
        }, "agent@host", client=cli)

        # Hook sweep_sessions called inside _session_open (after line 1420 is_active check
        # and before acquiring _sess_lock at line 1434) to run disable_client(cli["id"]).
        orig_sweep = b.sweep_sessions
        disabled_once = []

        def disable_during_open():
            if req.status == "deciding" and not disabled_once:
                disabled_once.append(True)
                b.disable_client(cli["id"], "alice")
            return orig_sweep()

        b.sweep_sessions = disable_during_open
        code, _ = b.decide_via("dashboard", req.id, "approve", "alice")
        self.assertEqual(code, 200)
        b.wait(req.id, 5)
        self.assertTrue(disabled_once)
        self.assertEqual(req.status, "failed")
        self.assertIn("revoked", req.error)
        self.assertEqual(b.active_sessions(), [])

        # Re-enabling the client must NOT uncover any zombie session.
        self.assertEqual(b.enable_client(cli["id"], "alice"), "enabled")
        self.assertEqual(b.active_sessions(), [])


class F6F7CatalogGenAndBindingsTests(t.Harness):
    enrolled_agent = True       # it makes timed grants: never offered to the shared key
    """F6 & F7: _cfg_gen bumps on credential CRUD and credential_bindings TOCTOU closure."""

    decision = None

    def tweak(self, cfg):
        cfg["secrets"]["svc"]["allowed_hosts"] = ["127.0.0.1", "localhost"]
        cfg["plans"] = {"enabled": True, "allow_legacy": True}
        cfg["sessions"] = {"enabled": True}
        cfg["ws_sessions"] = {"enabled": True}
        cfg["timed_grants"] = {"enabled": True, "durations": [15], "max_minutes": 60}

    def test_f6_create_item_bumps_cfg_gen_so_stale_refresh_does_not_erase_it(self):
        b = self.broker
        orig_catalog = b.backend.catalog
        read_done = threading.Event()
        release_refresh = threading.Event()
        blocked_once = []

        def slow_catalog():
            rows = orig_catalog()
            if not blocked_once:
                blocked_once.append(True)
                read_done.set()
                release_refresh.wait(5)
            return rows

        b.backend.catalog = slow_catalog
        th = threading.Thread(target=b.refresh_catalog, daemon=True)
        th.start()
        self.assertTrue(read_done.wait(5))

        gen_before = b._cfg_gen
        res = b.create_credential("brandnew", "api.example.com", "S3CR3T-NEW-VAL", "alice")
        self.assertEqual(res["status"], "created")
        self.assertGreater(b._cfg_gen, gen_before)
        self.assertIn("brandnew", b.cfg["secrets"])

        release_refresh.set()
        th.join(5)
        self.assertFalse(th.is_alive())
        # Stale refresh must have detected _cfg_gen moved and NOT erased brandnew!
        self.assertIn("brandnew", b.cfg["secrets"])

    def test_f6_delete_credential_bumps_cfg_gen_so_stale_refresh_does_not_resurrect_it(self):
        b = self.broker
        orig_catalog = b.backend.catalog
        read_done = threading.Event()
        release_refresh = threading.Event()
        blocked_once = []

        def slow_catalog():
            rows = orig_catalog()
            if not blocked_once:
                blocked_once.append(True)
                read_done.set()
                release_refresh.wait(5)
            return rows

        b.backend.catalog = slow_catalog
        th = threading.Thread(target=b.refresh_catalog, daemon=True)
        th.start()
        self.assertTrue(read_done.wait(5))

        # Patch _refresh_if to a no-op during delete so we specifically verify the stale
        # concurrent refresh cannot resurrect "svc" in memory.
        with mock.patch.object(b, "_refresh_if"):
            res = b.delete_credential("svc", "svc", "alice")
        self.assertEqual(res["status"], "deleted")
        self.assertNotIn("svc", b.cfg["secrets"])

        release_refresh.set()
        th.join(5)
        self.assertNotIn("svc", b.cfg["secrets"])

    def test_f7_credential_bindings_counts_deciding_and_blocks_delete(self):
        b = self.broker
        req = b.create("env", ["svc"], {"argv": ["true"]}, "agent@host")
        in_release = threading.Event()
        release_go = threading.Event()
        orig_release = b._release

        def slow_release(r):
            in_release.set()
            release_go.wait(5)
            return orig_release(r)

        b._release = slow_release
        code, _ = b.decide_via("dashboard", req.id, "approve", "alice")
        self.assertEqual(code, 200)
        self.assertTrue(in_release.wait(5))
        self.assertEqual(req.status, "deciding")

        self.assertEqual(b.credential_bindings("svc")["pending"], 1)
        res = b.delete_credential("svc", "svc", "alice")
        self.assertEqual(res["status"], "refused")
        self.assertEqual(res["reason"], "bound")

        release_go.set()
        b.wait(req.id, 5)
        self.assertEqual(req.status, "approved")

    def test_f7_cred_busy_blocks_concurrent_create_during_delete(self):
        b = self.broker
        in_delete = threading.Event()
        release_delete = threading.Event()
        orig_delete = b.backend.delete

        def slow_delete(item):
            in_delete.set()
            release_delete.wait(5)
            return orig_delete(item)

        b.backend.delete = slow_delete
        res_box = {}
        th = threading.Thread(target=lambda: res_box.setdefault("del", b.delete_credential("svc", "svc", "alice")),
                              daemon=True)
        th.start()
        self.assertTrue(in_delete.wait(5))

        with self.assertRaises(PermissionError) as cm:
            b.create("env", ["svc"], {"argv": ["true"]}, "agent@host")
        self.assertIn("being modified", str(cm.exception))

        release_delete.set()
        th.join(5)
        self.assertEqual(res_box["del"]["status"], "deleted")

    def test_f6_remaining_crud_paths_bump_cfg_gen(self):
        b = self.broker
        # 1) set_credential_meta (add alias)
        meta = b.credential_stored_meta("svc")
        sha = crededitor.digest(meta)
        gen = b._cfg_gen
        res = b.set_credential_meta("svc", {**meta, "aliases": ["svc_old"]}, sha, "alice")
        self.assertEqual(res["status"], "saved")
        self.assertGreater(b._cfg_gen, gen)
        self.assertEqual(b.cfg["aliases"].get("svc_old"), "svc")

        # 2) add_value
        sha = crededitor.digest(b.credential_stored_meta("svc"))
        gen = b._cfg_gen
        res = b.add_value("svc", "EXTRA_TOK", "S3CR3T-EXTRA-VAL", sha, "alice", confirm=True)
        self.assertEqual(res["status"], "ok")
        self.assertGreater(b._cfg_gen, gen)
        self.assertIn("EXTRA_TOK", b.cfg["secrets"]["svc"]["vars"])

        # 3) remove_value
        sha = crededitor.digest(b.credential_stored_meta("svc"))
        gen = b._cfg_gen
        res = b.remove_value("svc", "EXTRA_TOK", sha, "alice", confirm=True)
        self.assertEqual(res["status"], "ok")
        self.assertGreater(b._cfg_gen, gen)
        self.assertNotIn("EXTRA_TOK", b.cfg["secrets"]["svc"]["vars"])

        # 4) remove_alias
        sha = crededitor.digest(b.credential_stored_meta("svc"))
        gen = b._cfg_gen
        res = b.remove_alias("svc", "svc_old", sha, "alice")
        self.assertEqual(res["status"], "ok")
        self.assertGreater(b._cfg_gen, gen)
        self.assertNotIn("svc_old", b.cfg["aliases"])

        # 5) rename_credential
        sha = crededitor.digest(b.credential_stored_meta("svc"))
        gen = b._cfg_gen
        res = b.rename_credential("svc", "svc_moved", sha, "alice")
        self.assertEqual(res["status"], "renamed")
        self.assertGreater(b._cfg_gen, gen)
        self.assertIn("svc_moved", b.cfg["secrets"])

    def test_f7_set_credential_meta_and_rename_recheck_collisions_under_cfg_lock(self):
        b = self.broker
        c2 = b.create_credential("other", "api.example.com", "S3CR3T-OTHER", "alice")
        self.assertEqual(c2["status"], "created")

        # Nit #5: set_credential_meta re-checks alias collisions inside _cfg_lock even when
        # the unlocked pre-check saw the alias as free.
        meta = b.credential_stored_meta("svc")
        sha = crededitor.digest(meta)
        real_lock = b._cfg_lock
        injected = []

        class _InjectOnEnter:
            def __enter__(self):
                real_lock.acquire()
                if not injected:
                    injected.append(True)
                    b.cfg["aliases"]["race_alias"] = "other"
                return self

            def __exit__(self, *exc):
                real_lock.release()
                return False

        b._cfg_lock = _InjectOnEnter()
        try:
            res = b.set_credential_meta("svc", {**meta, "aliases": ["race_alias"]}, sha, "alice")
        finally:
            b._cfg_lock = real_lock
        self.assertTrue(injected)
        self.assertEqual(res["status"], "refused")
        self.assertEqual(res["reason"], "alias_taken")
        self.assertNotIn("race_alias", b.cfg["secrets"]["svc"].get("aliases") or ())

        # Concurrent rename_credential target collision: two renames to the same target name.
        c3 = b.create_credential("third", "api.example.com", "S3CR3T-THIRD", "alice")
        self.assertEqual(c3["status"], "created")
        sha_other = crededitor.digest(b.credential_stored_meta("other"))
        sha_third = crededitor.digest(b.credential_stored_meta("third"))
        in_set_meta = threading.Event()
        release_set_meta = threading.Event()
        orig_set_meta = b.backend.set_meta
        paused_once = []

        def pause_first_rename(item, m):
            if not paused_once and m.get("name") == "shared_target":
                paused_once.append(True)
                in_set_meta.set()
                release_set_meta.wait(5)
            return orig_set_meta(item, m)

        b.backend.set_meta = pause_first_rename
        r1, r2 = {}, {}
        t1 = threading.Thread(
            target=lambda: r1.setdefault("out", b.rename_credential("other", "shared_target", sha_other, "alice")),
            daemon=True,
        )
        t1.start()
        self.assertTrue(in_set_meta.wait(5))
        t2 = threading.Thread(
            target=lambda: r2.setdefault("out", b.rename_credential("third", "shared_target", sha_third, "alice")),
            daemon=True,
        )
        t2.start()
        release_set_meta.set()
        t1.join(5)
        t2.join(5)
        self.assertEqual(r1["out"]["status"], "renamed")
        self.assertEqual(r2["out"]["status"], "refused")
        self.assertEqual(r2["out"]["reason"], "exists")
        self.assertIn("shared_target", b.cfg["secrets"])
        self.assertIn("third", b.cfg["secrets"])

    def test_f7_cred_busy_blocks_plan_session_ws_always_and_grant(self):
        b = self.broker
        b.backend.put("WsBusyItem", "password", "S3CR3T-WS-BUSY", create=True, meta={
            "name": "wsbusy", "vars": {"WS_TOK": {"field": "password"}},
            "allowed_hosts": ["127.0.0.1"], "ws": {"handshake": "home-assistant"},
        })
        b._refresh_if(0)

        # Build valid requests before marking credentials busy so we test each guarded entry point.
        who = {"via": "user", "approver": "alice", "channel": "dashboard"}
        agent, _ = b.clients.authenticate(self.agent_key, None)   # enrolled: the shared key gets no grant
        req_http = b.create("http", ["svc"], {
            "method": "GET", "url": "https://127.0.0.1/ok", "headers": {},
        }, "agent@host", client=agent)
        req_http.risk = {"level": "low", "model": "stub", "reasons": []}
        req_sess = b.create("session", ["svc"], {
            "hosts": ["127.0.0.1"], "methods": ["GET"], "ttl_s": 120, "max_calls": 5, "purpose": "t",
        }, "agent@host")
        req_sess.spec["final"] = (120, 5)
        req_ws = b._enqueue_request("ws_session", ["wsbusy"], {
            "scheme": "ws", "host": "127.0.0.1", "port": 80, "target": "/api/websocket",
            "max_bytes": 4096, "max_frame_bytes": 1024, "idle_s": 60,
            "sig": b._ws_sig(b.cfg["secrets"]["wsbusy"]), "final": (120, 5),
        }, "agent@host", 60, None, None)

        self.assertTrue(b._acquire_cred_manage("svc"))
        self.assertTrue(b._acquire_cred_manage("wsbusy"))
        try:
            # 1) submit_plan blocked
            with self.assertRaises(planflow.PlanRefused) as cm:
                b.submit_plan({
                    "v": 1, "task": "check", "ttl_seconds": 300,
                    "rules": [{"secret": "svc", "method": "GET", "host": "127.0.0.1", "port": 443,
                               "scheme": "https", "path_prefix": "/p", "max_uses": 1}],
                }, "agent@host")
            self.assertEqual(cm.exception.code, 409)
            self.assertIn("being modified", cm.exception.body["error"])

            # 2) _session_open blocked
            with self.assertRaises(sessions_mod.SessionOpenError) as cm_s:
                b._session_open(req_sess, who)
            self.assertIn("being modified", str(cm_s.exception))
            self.assertEqual(b.active_sessions(), [])

            # 3) _ws_open blocked (stub out socket/handshake so we hit the _sess_lock check cleanly)
            s1, s2 = socket.socketpair()
            try:
                with (mock.patch.object(b.dest_guard, "connect", return_value=s1),
                      mock.patch.object(ws_mod.wsproto, "handshake", return_value=(b"", {})),
                      mock.patch.object(ws_mod, "run_handshake")):
                    with self.assertRaises(sessions_mod.SessionOpenError) as cm_w:
                        b._ws_open(req_ws, who)
                self.assertIn("being modified", str(cm_w.exception))
                self.assertEqual(b.active_sessions(), [])
                self.assertEqual(s1.fileno(), -1)   # _ws_open closed the socket on refusal
            finally:
                s1.close()
                s2.close()

            # 4) _add_always blocked
            self.assertEqual(b._add_always("svc", "http", "127.0.0.1", "alice"), ("failed", None))
            self.assertEqual(b.cfg["secrets"]["svc"].get("standing") or [], [])

            # 5) _grant_create blocked
            b._grant_create(req_http, 15, "alice", "dashboard", who, rule_scope="any")
            self.assertEqual(b.active_grants(), [])
            refused = self.events("grant_refused")
            self.assertEqual(len(refused), 1)
            self.assertEqual(refused[0]["reason"], "credential is being modified")
        finally:
            b._release_cred_manage("svc")
            b._release_cred_manage("wsbusy")


class F10PlanClaimExpiryRaceTests(t.Harness):
    """F10: PlanStore.sweep / approve() must not expire a plan after decide_via claimed it."""

    decision = None

    def tweak(self, cfg):
        cfg["plans"] = {"enabled": True, "allow_legacy": True, "pending_ttl_s": 120}

    def test_f10_plan_approval_succeeds_if_pending_ttl_ticks_before_activate(self):
        b = self.broker
        now = [1000.0]
        mono = [100.0]
        b.plans.now = lambda: now[0]
        b.plans.mono = lambda: mono[0]

        req = b.submit_plan({
            "v": 1, "task": "read", "ttl_seconds": 300,
            "rules": [{
                "secret": "svc", "method": "GET", "host": "127.0.0.1", "port": 443,
                "scheme": "https", "path_prefix": "/ok", "max_uses": 1,
            }],
        }, "agent@host")
        # Ensure PlanStore pending_until is aligned to our fake clock.
        b.plans.set_request(req.plan_id, req.id, now[0] + 120)

        in_activate = threading.Event()
        release_activate = threading.Event()
        orig_activate = b._plan_activate

        def slow_activate(r, who):
            in_activate.set()
            release_activate.wait(5)
            return orig_activate(r, who)

        b._plan_activate = slow_activate
        code, _ = b.decide_plan("approve_confirmed", "alice", rid=req.id, granted_s=300)
        self.assertEqual(code, 200)
        self.assertTrue(in_activate.wait(5))

        # Advance clock past pending_until and sweep PlanStore before _plan_activate runs!
        now[0] += 240.0
        mono[0] += 240.0
        self.assertEqual(b.plans.sweep(), 0)
        self.assertEqual(b.plans.get_view(req.plan_id)["state"], "pending")

        release_activate.set()
        b.wait(req.id, 5)
        self.assertEqual(req.status, "approved")
        self.assertEqual(b.plans.get_view(req.plan_id)["state"], "active")


if __name__ == "__main__":
    unittest.main()
