"""Streamed downloads, the request side: the `downloads` config, the single-use ticket an approval issues
instead of an upstream call, its delivery, and how long the request is kept for the outcome lookup.

The relay (`GET /v1/requests/{id}/body`) is Task 7; nothing here makes an upstream call for a download.
"""
import _fast  # noqa: F401  (test-only: prompt server shutdown, fake-clock helpers)
import json
import os
import sys
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import plan_base  # noqa: E402
import test_sessions as ts  # noqa: E402
from secret_broker import broker as broker_mod, downloads  # noqa: E402


class Config(unittest.TestCase):
    def test_defaults(self):
        self.assertEqual(downloads.parse_config(None), {"max_bytes": 268435456, "ticket_ttl_s": 60})
        self.assertEqual(downloads.parse_config({}), {"max_bytes": 268435456, "ticket_ttl_s": 60})

    def test_bounds(self):
        for ok in (1_048_576, 4_294_967_296):
            self.assertEqual(downloads.parse_config({"max_bytes": ok})["max_bytes"], ok)
        for bad in (1_048_575, 4_294_967_297, True, "268435456", 2.5e8):
            with self.assertRaises(ValueError) as cm:
                downloads.parse_config({"max_bytes": bad})
            self.assertIn("downloads.max_bytes", str(cm.exception))
        for ok in (10, 600):
            self.assertEqual(downloads.parse_config({"ticket_ttl_s": ok})["ticket_ttl_s"], ok)
        for bad in (9, 601, False, None, "60"):
            with self.assertRaises(ValueError) as cm:
                downloads.parse_config({"ticket_ttl_s": bad})
            self.assertIn("downloads.ticket_ttl_s", str(cm.exception))

    def test_unknown_key_and_shape(self):
        with self.assertRaises(ValueError) as cm:
            downloads.parse_config({"enabled": True})
        self.assertIn("downloads.enabled", str(cm.exception))
        with self.assertRaises(ValueError):
            downloads.parse_config([])

    def test_startup_refuses_a_bad_block(self):
        cfg = {"downloads": {"ticket_ttl_s": 5}, "backend": {"type": "nope"}}
        with mock.patch.object(sys, "argv", ["secret_broker"]), \
                mock.patch.dict(os.environ, {"BROKER_CONFIG": json.dumps(cfg)}):
            from secret_broker import __main__ as main_mod
            with self.assertRaises((SystemExit, ValueError)) as cm:
                main_mod.main()
        self.assertIn("downloads.ticket_ttl_s", str(cm.exception))

    def test_outcome_labels(self):
        self.assertEqual(downloads.OUTCOMES, {"complete", "credential_in_response", "too_large", "upstream_error",
                                              "upstream_timeout", "client_gone", "encoded_response", "revoked",
                                              "refused"})


class TicketUnit(unittest.TestCase):
    def setUp(self):
        self.t = downloads.Tickets(60)
        self.spec = {"kind": "http", "names": ["x"], "spec": {"method": "GET"}}

    def test_redeem_once(self):
        tk = self.t.issue("rid1", "c-1", self.spec, 1000.0)
        self.assertGreaterEqual(len(tk), 43)
        self.assertEqual(self.t.redeem("rid1", "c-1", tk, 1001.0), self.spec)
        self.assertIsNone(self.t.redeem("rid1", "c-1", tk, 1001.0))

    def test_wait_outcome_waits_for_the_record_and_then_the_settle(self):
        import threading
        tk = self.t.issue("rid1", "c-1", self.spec, time.time())
        t0 = time.monotonic()
        self.t.wait_outcome("rid1", 0.2)                    # a live ticket: waits the whole time
        self.assertGreaterEqual(time.monotonic() - t0, 0.19)
        self.t.redeem("rid1", "c-1", tk, time.time())
        done = threading.Event()
        th = threading.Thread(target=lambda: (self.t.wait_outcome("rid1", 10), done.set()))
        th.start()
        self.assertFalse(done.wait(0.2))                    # running: still waiting
        self.t.record("rid1", "complete", 7, time.time(), settled=False)
        self.assertIsNone(self.t.outcome("rid1"))           # recorded, not reported while unsettled
        self.assertFalse(done.wait(0.2))                    # and the poll waits for the relay to settle
        self.t.settle("rid1")
        self.assertEqual(self.t.outcome("rid1"), {"outcome": "complete", "bytes": 7})
        self.assertTrue(done.wait(5))
        th.join(5)
        t0 = time.monotonic()
        self.t.wait_outcome("rid1", 5)                      # settled: at once
        self.t.wait_outcome("nope", 5)                      # unknown: at once
        self.assertLess(time.monotonic() - t0, 1)

    def test_late(self):
        tk = self.t.issue("rid1", "c-1", self.spec, 1000.0)
        self.assertIsNone(self.t.redeem("rid1", "c-1", tk, 1060.0))
        self.assertIsNone(self.t.redeem("rid1", "c-1", tk, 1001.0))       # dropped once late

    def test_other_client_and_wrong_ticket_do_not_burn_it(self):
        tk = self.t.issue("rid1", "c-1", self.spec, 1000.0)
        self.assertIsNone(self.t.redeem("rid1", "c-2", tk, 1001.0))
        self.assertIsNone(self.t.redeem("rid1", "c-1", tk[:-1] + ("A" if tk[-1] != "A" else "B"), 1001.0))
        self.assertIsNone(self.t.redeem("rid2", "c-1", tk, 1001.0))
        self.assertIsNone(self.t.redeem("rid1", "c-1", None, 1001.0))
        self.assertEqual(self.t.redeem("rid1", "c-1", tk, 1001.0), self.spec)

    def test_record_and_outcome(self):
        tk = self.t.issue("rid1", "c-1", self.spec, 1000.0)
        self.assertIsNone(self.t.outcome("rid1"))
        self.t.redeem("rid1", "c-1", tk, 1001.0)
        self.assertTrue(self.t.holds("rid1", 5000.0))            # running: held (up to RUNNING_CEILING_S)
        self.t.record("rid1", "too_large", 5, 1002.0)
        self.assertEqual(self.t.outcome("rid1"), {"outcome": "too_large", "bytes": 5})
        self.t.record("rid1", "complete", 9, 1003.0)                # no longer running: ignored
        self.assertEqual(self.t.outcome("rid1"), {"outcome": "too_large", "bytes": 5})
        with self.assertRaises(ValueError):
            self.t.record("rid1", "exploded", 0, 1003.0)
        self.t.forget("rid1")
        self.assertIsNone(self.t.outcome("rid1"))


    def test_record_needs_a_running_download(self):
        self.t.record("never", "complete", 1, 1000.0)
        self.assertIsNone(self.t.outcome("never"))
        self.t.issue("rid1", "c-1", self.spec, 1000.0)
        self.t.record("rid1", "complete", 1, 1000.0)                # issued, not redeemed: ignored
        self.assertIsNone(self.t.outcome("rid1"))

    def test_running_ceiling(self):
        tk = self.t.issue("rid1", "c-1", self.spec, 1000.0)
        self.t.redeem("rid1", "c-1", tk, 1001.0)
        self.assertTrue(self.t.holds("rid1", 1001.0 + downloads.RUNNING_CEILING_S - 1))
        self.assertFalse(self.t.holds("rid1", 1001.0 + downloads.RUNNING_CEILING_S))
        self.assertEqual(downloads.RUNNING_CEILING_S, 6 * 3600)

    def test_abandoned_tickets_are_reported(self):
        gone = []
        t = downloads.Tickets(60, on_abandon=gone.append)
        a, b, c = ({"kind": "plan", "n": i} for i in range(3))
        tk = t.issue("r1", "c-1", a, 1000.0)
        t.redeem("r1", "c-1", tk, 1001.0)                          # redeemed: never abandoned
        t.forget("r1")
        t.issue("r2", "c-1", b, 1000.0)
        t.sweep(1059.0)
        self.assertEqual(gone, [])
        t.sweep(1060.0)                                             # expired unredeemed
        self.assertEqual(gone, [b])
        tk = t.issue("r3", "c-1", c, 1000.0)
        self.assertIsNone(t.redeem("r3", "c-1", tk, 1060.0))        # late
        self.assertEqual(gone, [b, c])
        t.issue("r4", "c-1", a, 1000.0)
        t.forget("r4")
        self.assertEqual(gone, [b, c, a])


class Requests(ts.SBase):
    def ask_download(self, path="/api/self", extra=None, key=ts.KEY):
        body = {"mode": "http", "names": ["unifi"], "method": "GET", "url": self.url(path), "headers": {},
                "source": "t@box", "download": True}
        body.update(extra or {})
        return self.as_client(key, "POST", "/v1/requests", body)

    def test_policy_release_issues_a_ticket_and_calls_nothing(self):
        self.broker.cfg["secrets"]["unifi"]["approval"] = "allow"
        code, text = self.ask_download()
        self.assertEqual(code, 202, text)
        rid = json.loads(text)["id"]
        res = self.result(rid)
        self.assertEqual(res["status"], "approved", res)
        self.assertEqual(set(res), {"status", "download"})
        tk = res["download"]["ticket"]
        self.assertIsInstance(tk, str)
        self.assertEqual(self.st["seen"], [])                       # no upstream request at all
        self.assertEqual(self.events("http_executed"), [])
        ev = self.events("http_download_ticket")
        self.assertEqual(len(ev), 1)
        self.assertNotIn(tk, self.audit_text())
        self.assertEqual(self.events("delivered")[-1]["kind"], "download_ticket")
        self.assertTrue(self.events("requested")[-1]["download"])
        # afterwards: released, with the (not yet recorded) outcome
        code, text = self.as_client(ts.KEY, "GET", f"/v1/requests/{rid}?wait=0")
        self.assertEqual(json.loads(text), {"status": "released", "download_outcome": None})
        cid = self.broker._by_id[rid].client["id"]
        spec = self.broker.downloads.redeem(rid, cid, tk, time.time())
        self.assertEqual(spec["kind"], "http")
        self.assertEqual(spec["names"], ["unifi"])
        self.assertEqual(spec["spec"]["url"], self.url("/api/self"))
        self.assertIsNone(self.broker.downloads.redeem(rid, cid, tk, time.time()))
        self.broker.downloads.record(rid, "credential_in_response", 0, time.time())
        self.assertEqual(self.result(rid), {"status": "released",
                                            "download_outcome": {"outcome": "credential_in_response", "bytes": 0}})
        self.assertEqual(self.st["seen"], [])

    def test_human_approval_issues_a_ticket(self):
        code, text = self.ask_download()
        self.assertEqual(code, 202, text)
        rid = json.loads(text)["id"]
        self.broker.flush_notifications(10)
        msg = self.notifier.sent[-1]["message"]
        self.assertIn(downloads.MARK, msg)
        what, _ = broker_mod._describe(self.broker._by_id[rid])
        self.assertIn(downloads.MARK, what)
        self.approve(rid)
        res = self.result(rid)
        self.assertEqual(res["status"], "approved", res)
        self.assertIn("ticket", res["download"])
        self.assertEqual(self.st["seen"], [])
        row = next(r for r in self.broker.history.rows() if r["id"] == rid)
        self.assertTrue(row["download"])

    def test_download_must_be_true(self):
        for v in (False, "true", 1, None, {}):
            code, text = self.ask_download(extra={"download": v})
            self.assertEqual(code, 400, (v, text))
        code, text = self.as_client(ts.KEY, "POST", "/v1/requests", {
            "mode": "env", "names": ["unifi"], "argv": ["true"], "source": "t@box", "download": True})
        self.assertEqual(code, 400, text)

    def test_session_download_is_charged_once_and_calls_nothing(self):
        sid = self.open()
        s = self.sess(sid)
        seen = len(self.st["seen"])
        payload = {"mode": "http", "names": ["unifi"], "method": "GET", "url": self.url("/api/self"),
                   "headers": {}, "session": sid, "source": "t@box", "download": True,
                   "capture": ["CSRF=header:X-CSRF-Token"]}
        code, text = self.as_client(ts.KEY, "POST", "/v1/requests", payload)
        self.assertEqual(code, 202, text)
        rid = json.loads(text)["id"]
        res = self.result(rid)
        self.assertEqual(res["status"], "approved", res)
        self.assertIn("ticket", res["download"])
        self.assertEqual(len(self.st["seen"]), seen)
        self.assertEqual(s.calls, 1)
        spec = self.broker.downloads.redeem(rid, self.broker._by_id[rid].client["id"], res["download"]["ticket"],
                                            time.time())
        self.assertEqual(spec["kind"], "session")
        self.assertEqual(spec["session"], sid)
        self.assertEqual(spec["spec"]["capture_expr"], [("CSRF", "header", "x-csrf-token")])
        self.assertEqual(spec["spec"]["url"], self.url("/api/self"))
        self.assertIs(self.broker.download_session(sid, self.broker._by_id[rid].client["id"]), s)
        self.assertNotIn(sid, self.audit_text())

    def test_session_download_with_a_json_capture_is_invalid(self):
        sid = self.open()
        payload = {"mode": "http", "names": ["unifi"], "method": "GET", "url": self.url("/api/self"),
                   "headers": {}, "session": sid, "source": "t@box", "download": True,
                   "capture": ["X=json:$.data"]}
        code, text = self.as_client(ts.KEY, "POST", "/v1/requests", payload)
        self.assertEqual(code, 400, text)
        self.assertEqual(self.sess(sid).calls, 0)

    def test_download_session_rechecks_life(self):
        sid = self.open()
        cid = self.sess(sid).cid
        self.assertIsNotNone(self.broker.download_session(sid, cid))
        with self.assertRaises(ts.S.SessionError):
            self.broker.download_session(sid, "c-other")
        self.assertEqual(self.broker.session_close(sid, {"id": cid}), "done")
        with self.assertRaises(ts.S.SessionError):
            self.broker.download_session(sid, cid)

    def test_request_kept_while_its_download_runs(self):
        self.broker.cfg["secrets"]["unifi"]["approval"] = "allow"
        code, text = self.ask_download()
        rid = json.loads(text)["id"]
        res = self.result(rid)
        req = self.broker._by_id[rid]
        self.assertIsNotNone(self.broker.downloads.redeem(rid, req.client["id"], res["download"]["ticket"],
                                                          time.time()))
        req.expires = time.time() - 400
        with self.broker._lock:
            self.broker._expire_locked()
        self.assertIn(rid, self.broker._by_id)                      # running: kept
        self.broker.downloads.record(rid, "complete", 10, time.time())
        with self.broker._lock:
            self.broker._expire_locked()
        self.assertIn(rid, self.broker._by_id)                      # outcome not read yet: kept
        self.assertEqual(self.result(rid)["download_outcome"], {"outcome": "complete", "bytes": 10})
        with self.broker._lock:
            self.broker._expire_locked()
        self.assertNotIn(rid, self.broker._by_id)                   # read: dropped, and its state with it
        self.assertIsNone(self.broker.downloads.outcome(rid))

    def test_live_ticket_keeps_the_request(self):
        self.broker.cfg["secrets"]["unifi"]["approval"] = "allow"
        code, text = self.ask_download()
        rid = json.loads(text)["id"]
        self.result(rid)
        self.broker._by_id[rid].expires = time.time() - 400
        with self.broker._lock:
            self.broker._expire_locked()
        self.assertIn(rid, self.broker._by_id)                      # the ticket is still live
        with mock.patch("time.time", lambda: 10 ** 11):
            with self.broker._lock:
                self.broker._expire_locked()
        self.assertNotIn(rid, self.broker._by_id)


class Plans(plan_base.PBase):
    def test_plan_download_issues_a_ticket(self):
        pid = self.approve(self.manifest(rules=[self.read_rule(path_prefix="/v1/accounts", max_uses=9)]))
        hdr = {"Authorization": "Bearer {{SVC_TOKEN}}"}
        code, r = self.call(pid, "svc", "GET", "/v1/accounts/x", headers=hdr, extra={"download": True})
        self.assertEqual(code, 202, r)
        self.assertEqual(r["status"], "approved", r)
        tk = r["download"]["ticket"]
        self.assertEqual(self.upstream(), [])
        self.assertEqual(self.events("http_executed"), [])
        self.assertEqual(len(self.events("http_download_ticket")), 1)
        self.assertEqual(self.events("plan_used")[-1]["plan_id"], pid)
        rid = self.events("http_download_ticket")[-1]["id"]
        spec = self.broker.downloads.redeem(rid, self.client["id"], tk, time.time())
        self.assertEqual(spec["kind"], "plan")
        self.assertEqual(spec["names"], ["svc"])
        self.assertEqual((spec["frozen"].method, spec["frozen"].url),
                         ("GET", f"http://127.0.0.1:{self.port}/v1/accounts/x"))
        self.assertEqual(spec["match"].plan_id, pid)
        self.assertNotIn(plan_base.SVC_VALUE, json.dumps(r))

    def plan(self, pid):
        return self.broker.plans._plans[pid]

    def download(self, pid):
        return self.call(pid, "svc", "GET", "/v1/accounts/x", headers={"Authorization": "Bearer {{SVC_TOKEN}}"},
                         extra={"download": True})

    def test_last_use_stays_usable_until_the_relay_ends(self):
        pid = self.approve(self.manifest(rules=[self.read_rule(path_prefix="/v1/accounts", max_uses=1)]))
        code, r = self.download(pid)
        self.assertEqual(r["status"], "approved", r)
        self.broker.plans.sweep()                                   # the request thread is gone: still in flight
        p = self.plan(pid)
        self.assertEqual((p.state, p.inflight, p.uses_total), ("active", 1, 1))
        self.assertIsNotNone(self.broker.plans.time_left(pid))      # the relay's re-check passes
        rid = self.events("http_download_ticket")[-1]["id"]
        spec = self.broker.downloads.redeem(rid, self.client["id"], r["download"]["ticket"], time.time())
        spec["match"].release()                                     # what the relay does in its finally
        self.assertEqual((p.state, p.inflight), ("exhausted", 0))

    def test_unredeemed_ticket_gives_the_last_use_back(self):
        pid = self.approve(self.manifest(rules=[self.read_rule(path_prefix="/v1/accounts", max_uses=1)]))
        code, r = self.download(pid)
        self.assertEqual(r["status"], "approved", r)
        p = self.plan(pid)
        self.broker.downloads.sweep(time.time() + self.broker.downloads.ttl_s + 1)
        self.assertEqual((p.state, p.inflight, p.uses_total), ("active", 0, 0))
        code, r = self.download(pid)                                # the use is there again
        self.assertEqual(r["status"], "approved", r)
        self.assertEqual(self.upstream(), [])


class PlanInflight(plan_base.PBase):
    plans_cfg = {"max_inflight": 1}

    def test_outstanding_ticket_counts_against_max_inflight(self):
        pid = self.approve(self.manifest(rules=[self.read_rule(path_prefix="/v1/accounts", max_uses=9)]))
        hdr = {"Authorization": "Bearer {{SVC_TOKEN}}"}
        code, r = self.call(pid, "svc", "GET", "/v1/accounts/x", headers=hdr, extra={"download": True})
        self.assertEqual(r["status"], "approved", r)
        self.broker.plans.sweep()
        code, r2 = self.call(pid, "svc", "GET", "/v1/accounts/x", headers=hdr, extra={"download": True})
        self.assertEqual(code, 429, r2)
        self.assertEqual(r2.get("reason"), "inflight_limit", r2)


if __name__ == "__main__":
    unittest.main()
