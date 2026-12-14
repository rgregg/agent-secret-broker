"""tools/replay_approval_options.py: the audit-log replay for the approval-options design (step 0)."""
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
import replay_approval_options as rp  # noqa: E402

T0 = 1765584000.0       # 2026-12-13T00:00:00Z


class Log:
    def __init__(self):
        self.lines = []
        self.n = 0

    def req(self, mode, t, names=("svc",), client="c-1", decision="approve", risk="low", prompted=True, **fields):
        self.n += 1
        rid = f"r{self.n}"
        base = {"id": rid, "mode": mode, "names": list(names), "client_id": client}
        self.lines.append({"event": "requested", "ts": T0 + t, **base, **fields})
        self.lines.append({"event": "assessed", "ts": T0 + t, **base, "risk": risk})
        if prompted:
            self.lines.append({"event": "notified", "ts": T0 + t, **base})
            if decision:
                self.lines.append({"event": "decided", "ts": T0 + t + 5, **base, "decision": decision, "via": "user"})
        return rid

    def path(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "audit.jsonl")
        with open(p, "w") as f:
            for i, ln in enumerate(self.lines):
                f.write(json.dumps({"seq": i, **ln}) + "\n")
        return p


def row(prompts, kind, minutes):
    s, c, _, _ = rp.simulate(prompts, kind, minutes)
    return s, c


class LoadTests(unittest.TestCase):
    def test_only_prompted_requests_are_counted(self):
        lg = Log()
        lg.req("http", 0, method="GET", url="https://a/x")
        lg.req("http", 10, method="GET", url="https://a/x", prompted=False)    # auto-approved: not a prompt
        p = rp.load(lg.path())
        self.assertEqual(len(p), 1)
        self.assertTrue(p[0]["approved"])
        self.assertEqual(p[0]["risk"], "low")

    def test_since_until_filter(self):
        lg = Log()
        lg.req("http", 0, method="GET", url="https://a/x")
        lg.req("http", 2 * 86400, method="GET", url="https://a/x")
        self.assertEqual(len(rp.load(lg.path(), until=T0 + 86400)), 1)
        self.assertEqual(len(rp.load(lg.path(), since=T0 + 86400)), 1)

    def test_garbage_lines_are_skipped(self):
        lg = Log()
        lg.req("http", 0, method="GET", url="https://a/x")
        p = lg.path()
        with open(p, "a") as f:
            f.write("not json\n\n{\"event\": \"notified\"}\n")
        self.assertEqual(len(rp.load(p)), 1)


class SimulateTests(unittest.TestCase):
    def test_exact_covers_only_the_same_request(self):
        lg = Log()
        lg.req("http", 0, method="GET", url="https://a/x")
        lg.req("http", 60, method="GET", url="https://a/x")
        lg.req("http", 120, method="GET", url="https://a/y")
        p = rp.load(lg.path())
        self.assertEqual(row(p, "once", 0), (3, 0))
        self.assertEqual(row(p, "exact", 15), (2, 1))
        self.assertEqual(row(p, "any", 15), (1, 2))

    def test_deadline_ends_a_grant(self):
        lg = Log()
        lg.req("http", 0, method="GET", url="https://a/x")
        lg.req("http", 20 * 60, method="GET", url="https://a/x")
        p = rp.load(lg.path())
        self.assertEqual(row(p, "exact", 15), (2, 0))
        self.assertEqual(row(p, "exact", 30), (1, 1))

    def test_a_denied_prompt_makes_no_grant(self):
        lg = Log()
        lg.req("http", 0, method="GET", url="https://a/x", decision="deny")
        lg.req("http", 60, method="GET", url="https://a/x")
        self.assertEqual(row(rp.load(lg.path()), "any", 60), (2, 0))

    def test_client_and_credential_set_bind(self):
        lg = Log()
        lg.req("http", 0, method="GET", url="https://a/x")
        lg.req("http", 60, method="GET", url="https://a/x", client="c-2")
        lg.req("http", 90, method="GET", url="https://a/x", names=("svc", "other"))
        self.assertEqual(row(rp.load(lg.path()), "any", 60), (3, 0))

    def test_ceiling_uses_the_rating_and_missing_is_high(self):
        lg = Log()
        lg.req("http", 0, method="GET", url="https://a/x", risk="medium")
        lg.req("http", 60, method="POST", url="https://a/y", risk="low")
        lg.req("http", 90, method="DELETE", url="https://a/z", risk="high", decision="deny")
        lg.req("http", 95, method="DELETE", url="https://a/z", risk=None)
        self.assertEqual(row(rp.load(lg.path()), "ceiling", 60), (3, 1))

    def test_ceiling_does_not_cross_families_but_any_does(self):
        lg = Log()
        lg.req("http", 0, method="GET", url="https://a/x")
        lg.req("env", 60, argv=["python3", "x.py"], script_sha256=["ab"])
        p = rp.load(lg.path())
        self.assertEqual(row(p, "ceiling", 60), (2, 0))
        self.assertEqual(row(p, "any", 60), (1, 1))

    def test_hidden_env_script_never_under_a_ceiling(self):
        lg = Log()
        lg.req("env", 0, argv=["sh", "-c", "x"])
        lg.req("env", 60, argv=["sh", "run.sh"], script_markers=["unreadable"])
        p = rp.load(lg.path())
        self.assertEqual(row(p, "ceiling", 60), (2, 0))
        self.assertEqual(row(p, "any", 60), (1, 1))

    def test_exec_pinned_to_host_and_account(self):
        lg = Log()
        lg.req("exec", 0, names=("key",), host="nas", port=22, account="ryan", argv=["ls"], risk="low")
        lg.req("exec", 60, names=("key",), host="nas", port=22, account="ryan", script_digest="d1",
               interpreter="sh", risk="high")
        lg.req("exec", 90, names=("key",), host="pve", port=22, account="ryan", argv=["ls"], risk="low")
        lg.req("exec", 95, names=("key",), host="nas", port=22, account="root", argv=["ls"], risk="low")
        p = rp.load(lg.path())
        # today's behaviour (a ceiling at the first command's rating) covers nothing; option 4 covers the script
        self.assertEqual(row(p, "ceiling", 30), (4, 0))
        self.assertEqual(row(p, "any", 30), (3, 1))

    def test_unpinned_exec_host_makes_no_grant_and_is_never_covered(self):
        lg = Log()
        lg.req("exec", 0, names=("key",), host="nas", account="ryan", argv=["ls"])
        lg.req("exec", 60, names=("key",), host="nas", account="ryan", argv=["ls"], host_state="changed")
        self.assertEqual(row(rp.load(lg.path()), "any", 30), (2, 0))

    def test_ssh_without_a_host_key_covers_ssh_only(self):
        lg = Log()
        lg.req("ssh_sign", 0, names=("key",), risk="high")
        lg.req("ssh_sign", 60, names=("key",), risk="high")
        lg.req("exec", 90, names=("key",), host="nas", account="ryan", argv=["ls"])
        p = rp.load(lg.path())
        self.assertEqual(row(p, "exact", 30), (3, 0))       # no host key: no exact grant
        self.assertEqual(row(p, "any", 30), (2, 1))

    def test_human_only_modes_never_covered(self):
        lg = Log()
        lg.req("http", 0, method="GET", url="https://a/x")
        lg.req("http", 10, method="POST", url="https://a/x", store_as="new")
        lg.req("store", 20)
        self.assertEqual(row(rp.load(lg.path()), "any", 30), (3, 0))


class ReportTests(unittest.TestCase):
    def test_text_and_json(self):
        lg = Log()
        lg.req("http", 0, method="GET", url="https://a/x")
        lg.req("http", 60, method="GET", url="https://a/x")
        p = rp.load(lg.path())
        text = rp.report(p)
        self.assertIn("prompted requests in the log: 2", text)
        data = json.loads(rp.report(p, as_json=True))
        once = [r for r in data["rows"] if r["option"] == "once"][0]
        self.assertEqual((once["prompts"], once["covered"]), (2, 0))
        self.assertEqual(len(data["rows"]), 1 + 3 * len(rp.DURATIONS))

    def test_main_runs(self):
        lg = Log()
        lg.req("http", 0, method="GET", url="https://a/x")
        with mock.patch("sys.stdout", new=io.StringIO()) as out:
            self.assertEqual(rp.main([lg.path(), "--json"]), 0)
        self.assertIn("prompted_requests", out.getvalue())


if __name__ == "__main__":
    unittest.main()
