"""The atomic statements more than one instance relies on (run on Postgres too: RELAY_TEST_DATABASE_URL)."""

import asyncio
import tempfile
import unittest

from helpers import Clock, fresh_database

from asb_relay.store import CLOCK_SKEW_S, SPENT_CHALLENGE_GRACE, Store


class Atomic(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.clock = Clock()
        self.db = await fresh_database(self._tmp.name)
        self.store = Store(self.db, clock=self.clock)

    async def asyncTearDown(self):
        await self.db.close()
        self._tmp.cleanup()

    async def test_challenge_taken_once_even_concurrently(self):
        got = await asyncio.gather(*(self.store.spend_challenge("c" * 54, self.clock() + 300) for _ in range(10)))
        self.assertEqual(got.count(True), 1)

    async def test_a_spent_challenge_outlives_its_expiry_by_more_than_the_clock_skew(self):
        self.assertGreater(SPENT_CHALLENGE_GRACE, CLOCK_SKEW_S)
        exp = self.clock() + 300
        self.assertTrue(await self.store.spend_challenge("c" * 54, exp))
        # A sweeper whose clock runs CLOCK_SKEW_S ahead, while an instance behind it still takes the challenge as
        # unexpired: the row must still be there, so the second spend fails.
        self.clock.t = exp + CLOCK_SKEW_S + 1
        await self.store.sweep(10**9)
        self.assertFalse(await self.store.spend_challenge("c" * 54, exp))
        self.clock.t = exp + SPENT_CHALLENGE_GRACE + 1            # positive control: past the grace it is swept
        await self.store.sweep(10**9)
        self.assertEqual(await self.db.fetchall("SELECT * FROM spent_challenges"), [])

    async def test_counter_compare_and_set(self):
        self.assertTrue(await self.store.add_key("k", b"pub", "A.b.c", "production"))
        self.assertFalse(await self.store.add_key("k", b"pub", "A.b.c", "production"))
        got = await asyncio.gather(*(self.store.advance_counter("k", 1) for _ in range(5)))
        self.assertEqual(got.count(True), 1)
        self.assertFalse(await self.store.advance_counter("k", 1))
        self.assertTrue(await self.store.advance_counter("k", 7))
        self.assertEqual((await self.store.get_key("k"))["counter"], 7)

    async def test_rate_counter_windows(self):
        self.clock.t = 600 * 3_166_667 + 200       # 200 s into a 600 s window
        counts = [await self.store.hit("b", 600, 0.5) for _ in range(4)]
        self.assertEqual([c for c, _ in counts], [0.5, 1.0, 1.5, 2.0])
        self.assertEqual(counts[0][1], 400)
        self.clock.advance(400)
        self.assertEqual(await self.store.hit("b", 600), (1.0, 600))

    async def test_rate_counter_is_atomic(self):
        got = await asyncio.gather(*(self.store.hit("b", 3600) for _ in range(20)))
        self.assertEqual(sorted(c for c, _ in got), [float(i) for i in range(1, 21)])

    async def test_provider_token_swap(self):
        self.assertTrue(await self.store.swap_provider_token("K", None, 100, b"one"))
        self.assertFalse(await self.store.swap_provider_token("K", None, 101, b"two"))
        self.assertFalse(await self.store.swap_provider_token("K", 7, 102, b"three"))
        self.assertTrue(await self.store.swap_provider_token("K", 1, 100, b"four"))     # same second, new version
        self.assertFalse(await self.store.swap_provider_token("K", 1, 100, b"five"))    # the stale version loses
        self.assertEqual(await self.store.get_provider_token("K"), (2, 100, b"four"))
        self.assertTrue(await self.store.swap_provider_token("OTHER", None, 100, b"other key"))
        self.assertEqual(await self.store.get_provider_token("K"), (2, 100, b"four"))

    async def test_raise_state_only_raises(self):
        await self.store.raise_state("x", 10)
        await self.store.raise_state("x", 5)
        self.assertEqual(await self.store.get_state("x"), 10)
        await self.store.raise_state("x", 20)
        self.assertEqual(await self.store.get_state("x"), 20)

    async def test_delete_if_stale(self):
        await self.store.add_handle("h" * 22, "k", "ab" * 32, "sandbox", "t.o.p", b"hash", "1.0")
        self.assertFalse(await self.store.delete_if_stale("h" * 22, "ab" * 32, self.clock() - 1))
        self.assertFalse(await self.store.delete_if_stale("h" * 22, "cd" * 32, self.clock()))  # another token
        self.assertTrue(await self.store.delete_if_stale("h" * 22, "ab" * 32, self.clock()))
        self.assertIsNone(await self.store.get_handle("h" * 22))

    async def test_refresh_moves_token_changed_only_on_a_new_token(self):
        await self.store.add_handle("h" * 22, "k", "ab" * 32, "sandbox", "t.o.p", b"hash", "1.0")
        t0 = self.clock()
        self.clock.advance(100)
        self.assertTrue(await self.store.refresh_handle("h" * 22, "k", "ab" * 32, "1.1"))
        row = await self.store.get_handle("h" * 22)
        self.assertEqual((row["token_changed"], row["refreshed"], row["app_version"]), (t0, t0 + 100, "1.1"))
        self.clock.advance(100)
        self.assertTrue(await self.store.refresh_handle("h" * 22, "k", "cd" * 32, "1.1"))
        self.assertEqual((await self.store.get_handle("h" * 22))["token_changed"], t0 + 200)
        self.assertFalse(await self.store.refresh_handle("h" * 22, "other-key", "cd" * 32, "1.1"))

    async def test_trim_keeps_the_new_handle_and_the_newest_others(self):
        for i in range(7):
            await self.store.add_handle(f"{i}" * 22, "k", "ab" * 32, "sandbox", "t.o.p", b"hash", "1.0")
            self.clock.advance(1)
        await self.store.add_handle("x" * 22, "other", "ab" * 32, "sandbox", "t.o.p", b"hash", "1.0")
        await self.store.trim_handles("k", "0" * 22, 4)       # "0..." is the oldest, but it is the one to keep
        left = sorted(h["handle"][0] for h in await self.store.handles_of_key("k"))
        self.assertEqual(left, ["0", "3", "4", "5", "6"])
        self.assertIsNotNone(await self.store.get_handle("x" * 22))   # another key untouched

    async def test_schema_version_is_one_row_however_often_migrated(self):
        await self.db.migrate()
        await self.db.migrate()
        self.assertEqual(await self.db.fetchall("SELECT id, version FROM schema_version"), [(1, 1)])

    async def test_backend_is_the_one_asked_for(self):
        import os
        want = "postgres" if os.environ.get("RELAY_TEST_DATABASE_URL", "").startswith("postgres") else "sqlite"
        self.assertEqual(self.db.dialect, want)
