"""Regression tests for concurrency, deadlock, and state-machine fixes (F1-F10)."""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import hashlib
import os
import secrets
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

        t1 = threading.Thread(target=run_try_use, daemon=True)
        t1.start()
        self.assertTrue(in_plan_live.wait(5))

        t2 = threading.Thread(target=run_rename, daemon=True)
        t2.start()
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


class F3RevocationRaceTests(t.Harness):
    """F3: Revoked client cannot mint grants/standing/SSH rules or mutate vault after claim."""

    decision = None

    def tweak(self, cfg):
        cfg["timed_grants"] = {"enabled": True, "durations": [15], "max_minutes": 60}
        cfg["enrollment"] = {"enabled": True, "ttl_s": 300, "max_pending": 5}
        cfg["credential_requests"] = {"enabled": True}
        cfg["guidance_proposals"] = {"enabled": True}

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

    def test_f3_release_and_finish_checks_client_active_for_credential_and_guidance(self):
        b = self.broker
        cli = _enroll_client(b, "agent-rev3")
        req = b.create("guidance", ["svc"], {
            "entries": [{"name": "svc", "text": "only read operations"}],
        }, "agent@host", client=cli)
        with b._lock:
            req.status = "deciding"
            req.apply = frozenset({0})
        b.revoke_client(cli["id"], "alice")
        b._release_and_finish(req, {"via": "user", "approver": "alice", "channel": "dashboard"})
        self.assertEqual(req.status, "failed")
        self.assertEqual(req.error, "this client was revoked")
        self.assertIsNone(b.cfg["secrets"]["svc"].get("guidance"))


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
    """F6 & F7: _cfg_gen bumps on credential CRUD and credential_bindings TOCTOU closure."""

    decision = None

    def tweak(self, cfg):
        cfg["secrets"]["svc"]["allowed_hosts"] = ["127.0.0.1", "localhost"]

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
