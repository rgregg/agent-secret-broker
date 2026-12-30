"""The in-memory per-IP limiter: what it counts as one client, and that floods cannot evict the block counter."""

import unittest

from helpers import Clock

from asb_relay.limits import IpLimiter, client_key


class Limits(unittest.TestCase):
    def test_client_key(self):
        self.assertEqual(client_key("198.51.100.7"), "198.51.100.7")
        self.assertEqual(client_key("::ffff:198.51.100.7"), "198.51.100.7")
        self.assertEqual(client_key("2001:db8:1:2:aaaa::1"), "2001:db8:1:2::/64")
        self.assertEqual(client_key("2001:db8:1:2:ffff:ffff:ffff:ffff"), "2001:db8:1:2::/64")
        self.assertIsNone(client_key("not an ip"))
        self.assertIsNone(client_key(""))

    def test_ipv6_addresses_in_one_64_share_a_limit(self):
        lim = IpLimiter(clock=Clock())
        self.assertEqual(lim.hit("b", "2001:db8:1:2::1", 2, 3600), 0)
        self.assertEqual(lim.hit("b", "2001:db8:1:2::2", 2, 3600), 0)
        self.assertGreater(lim.hit("b", "2001:db8:1:2::3", 2, 3600), 0)
        self.assertEqual(lim.hit("b", "2001:db8:1:3::1", 2, 3600), 0)      # another /64

    def test_a_flood_of_other_buckets_cannot_evict_the_failure_count(self):
        lim = IpLimiter(clock=Clock(), max_entries=100)
        for _ in range(5):
            lim.hit("fail", "198.51.100.7", 5, 3600)
        self.assertGreater(lim.over("fail", "198.51.100.7", 5, 3600), 0)
        for i in range(1000):
            lim.hit("challenge", f"10.{i // 250}.{i % 250}.1", 100, 3600)
        self.assertLessEqual(len(lim), 101)
        self.assertGreater(lim.over("fail", "198.51.100.7", 5, 3600), 0)

    def test_expired_windows_are_dropped_first(self):
        clock = Clock()
        lim = IpLimiter(clock=clock, max_entries=10)
        for i in range(10):
            lim.hit("b", f"10.0.0.{i}", 1, 600)
        clock.advance(600)
        lim.hit("b", "10.0.1.1", 1, 600)
        self.assertEqual(len(lim), 1)
