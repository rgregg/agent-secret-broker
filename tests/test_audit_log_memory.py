"""Reading the audit log never holds it whole in memory.

The live log grew past 128 MB while the broker's container is limited to 256 MB (shared with the `bw` CLI). The
dashboard's request history (history.History) and the agent audit API's index (audit_api.AuditView) used to read
everything new in one `read()`, copy it and split it, so their first read peaked at about three times the bytes read
(+350 MB for a 148 MB log) and the kernel killed the broker. They now take the log line by line in bounded blocks;
these tests bound what one first read allocates, and check that streaming changes nothing they report.
"""
import json
import os
import sys
import tempfile
import tracemalloc
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from secret_broker import audit, audit_api, history  # noqa: E402

PAD = "x" * 600         # production records average about 765 bytes
LIMIT = 1 << 20         # what one first read may allocate; the old whole-file read took about 3x the file (48 MB here)


def write_log(path, n, with_ids=False, start=0):
    """`n` records; without ids neither reader keeps anything per record, so what a read allocates is its buffering."""
    with open(path, "a") as f:
        for i in range(start, start + n):
            rec = {"seq": i, "ts": 1_800_000_000 + i, "time": "2026-12-18T00:00:00Z", "event": "discovery",
                   "prev": "0" * 64, "pad": PAD}
            if with_ids:
                rid = f"req{i // 3:010d}"
                rec.update(id=rid, event=("requested", "approved", "delivered")[i % 3], mode="http",
                           names=["tok"], method="GET", url="https://example.com/x")
            f.write(json.dumps(rec, sort_keys=True) + "\n")


def peak_of(fn):
    tracemalloc.start()
    try:
        fn()
        return tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


class Bounded(unittest.TestCase):
    LINES = 24_000      # about 16 MB

    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        cls.path = os.path.join(cls.dir, "audit.jsonl")
        write_log(cls.path, cls.LINES)
        cls.size = os.path.getsize(cls.path)

    def test_history_first_read_is_bounded(self):
        h = history.History(self.path)
        peak = peak_of(h.refresh)
        self.assertEqual(h._pos, self.size)
        self.assertLess(peak, LIMIT, f"peak {peak} bytes reading a {self.size} byte log")

    def test_audit_index_first_read_is_bounded(self):
        v = audit_api.AuditView(self.path)
        peak = peak_of(v.refresh)
        self.assertEqual(v._pos, self.size)
        self.assertEqual(v._next, self.LINES)
        self.assertLess(peak, LIMIT, f"peak {peak} bytes reading a {self.size} byte log")

    def test_history_reads_only_a_tail_window(self):
        h = history.History(self.path, window=1 << 20)
        h.refresh()
        self.assertEqual(h._pos, self.size)
        h2 = history.History(self.path, window=1 << 20)
        peak = peak_of(h2.refresh)
        self.assertLess(peak, LIMIT)


class SameAnswers(unittest.TestCase):
    """Block boundaries and the window never change what the readers report."""

    def setUp(self):
        self.path = os.path.join(tempfile.mkdtemp(), "audit.jsonl")
        write_log(self.path, 300, with_ids=True)

    def test_read_lines(self):
        with open(self.path, "rb") as f:
            want = f.read().splitlines(keepends=True)
        self.assertEqual(list(audit.read_lines(self.path, 0, os.path.getsize(self.path))), want)
        second = len(want[0])
        self.assertEqual(list(audit.read_lines(self.path, second, second + len(want[1]))), want[1:2])
        self.assertEqual(audit.skip_partial_line(self.path, second), second)
        self.assertEqual(audit.skip_partial_line(self.path, second - 5), second)
        self.assertEqual(audit.skip_partial_line(self.path, 0), 0)

    def test_a_half_written_line_is_left_for_later(self):
        with open(self.path, "a") as f:
            f.write('{"seq": 300, "id": "req0000000100", "ev')
        size = os.path.getsize(self.path)
        h, v = history.History(self.path), audit_api.AuditView(self.path)
        h.refresh()
        v.refresh()
        self.assertLess(h._pos, size)
        self.assertEqual(h._pos, v._pos)
        self.assertEqual(v._next, 300)
        with open(self.path, "a") as f:     # the writer finishes the line
            f.write('ent": "requested", "ts": 1800000300, "time": "2026-12-18T00:00:00Z", "mode": "http", '
                    '"names": ["tok"]}\n')
        h.refresh()
        v.refresh()
        self.assertEqual((h._pos, v._pos, v._next), (os.path.getsize(self.path),) * 2 + (301,))
        self.assertEqual(h.detail("req0000000100", ("req0000000100",))[0]["outcome"], "pending")

    def test_history_rows_unchanged_and_incremental(self):
        h = history.History(self.path)
        rows = h.rows()
        self.assertEqual(len(rows), 100)
        self.assertTrue(all(r["outcome"] == "approved" and r["delivered"] for r in rows))
        write_log(self.path, 3, with_ids=True, start=300)
        self.assertEqual(len(h.rows()), 101)
        self.assertEqual(h.rows()[0]["id"], "req0000000100")

    def test_history_window_starts_on_a_whole_line(self):
        size = os.path.getsize(self.path)
        h = history.History(self.path, window=size // 2)
        rows = h.rows()
        self.assertTrue(40 <= len(rows) <= 60, len(rows))     # only requests whose `requested` is in the window
        self.assertTrue(all(len(h.detail(r["id"])[1]) == 3 for r in rows))
        self.assertEqual(h._pos, size)

    def test_audit_index_unchanged(self):
        v = audit_api.AuditView(self.path)
        self.assertEqual(v.bounds(), (0, 300, False))
        self.assertEqual(v.request_seqs("req0000000007"), [21, 22, 23])
        self.assertEqual([r["seq"] for r in v._read_from(10, 13)], [10, 11, 12])


if __name__ == "__main__":
    unittest.main()
