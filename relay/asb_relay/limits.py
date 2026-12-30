"""Per-IP limits, in memory only (the plan keeps IP addresses out of the database and out of logs).

Addresses are held as a keyed hash (a random key per process), only for the current window (at most a day), and
the table is capped. With several instances each one counts on its own, so the effective per-IP limit is the
limit times the instance count: put the platform's edge rate limiting in front as well (relay/README.md).
"""

import hashlib
import hmac
import ipaddress
import os
import time

MAX_ENTRIES = 200_000


class IpLimiter:
    def __init__(self, clock=time.time, max_entries=MAX_ENTRIES):
        self._key = os.urandom(32)
        self._clock = clock
        self._max = max_entries
        self._counts = {}       # (bucket, ip hash, window start) -> count

    def _id(self, ip):
        return hmac.new(self._key, ip.encode(), hashlib.sha256).digest()[:16]

    def _prune(self, now):
        # Windows are at most a day long: anything that started over a day ago is over.
        for k in [k for k in self._counts if k[2] + k[3] <= now]:
            del self._counts[k]
        while len(self._counts) >= self._max:          # still full: drop the oldest windows first
            del self._counts[min(self._counts, key=lambda k: k[2])]

    def hit(self, bucket, ip, limit, window, cost=1.0):
        """Count one use. Returns 0 if within `limit` for this window, else the seconds until it ends."""
        now = int(self._clock())
        start = now - now % window
        key = (bucket, self._id(ip), start, window)
        if key not in self._counts and len(self._counts) >= self._max:
            self._prune(now)
        count = self._counts.get(key, 0.0) + cost
        self._counts[key] = count
        return 0 if count <= limit else start + window - now

    def over(self, bucket, ip, limit, window):
        """Without counting: seconds until the window ends if `ip` is already over `limit`, else 0."""
        now = int(self._clock())
        start = now - now % window
        count = self._counts.get((bucket, self._id(ip), start, window), 0.0)
        return start + window - now if count >= limit else 0

    def sweep(self):
        self._prune(int(self._clock()))

    def __len__(self):
        return len(self._counts)


def in_networks(ip, networks):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in networks)
