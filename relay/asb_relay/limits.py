"""Per-IP limits, in memory only (the plan keeps IP addresses out of the database and out of logs).

Addresses are held as a keyed hash (a random key per process), only for the current window (at most a day), and
the table is capped. With several instances each one counts on its own, so the effective per-IP limit is the
limit times the instance count: put the platform's edge rate limiting in front as well (relay/README.md).
"""

import hashlib
import heapq
import hmac
import ipaddress
import os
import time

MAX_ENTRIES = 200_000
# Each class of bucket has its own table, so a flood of one cannot evict another: the failure counter behind IP
# blocks, and the day-long quotas (an hour-long flood would otherwise push them out first).
TABLE_OF = {"fail": "fail", "attest": "daily", "new_handle": "daily"}


def client_key(ip):
    """The unit a limit counts: an IPv4 address (IPv4-mapped IPv6 included), or an IPv6 /64 (one client usually
    holds a whole /64, so per-address counting would let it rotate addresses). None for anything unparsable."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if addr.version == 6:
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(ipaddress.ip_network(f"{addr}/64", strict=False))
    return str(addr)


class _Table:
    def __init__(self, max_entries):
        self.max = max_entries
        self.counts = {}        # (bucket, id, window start, window) -> count

    def prune(self, now):
        # Expired windows first; if still full, drop the tenth that ends soonest, in one pass.
        for k in [k for k in self.counts if k[2] + k[3] <= now]:
            del self.counts[k]
        if len(self.counts) >= self.max:
            for k in heapq.nsmallest(max(1, self.max // 10), self.counts, key=lambda k: k[2] + k[3]):
                del self.counts[k]


class IpLimiter:
    def __init__(self, clock=time.time, max_entries=MAX_ENTRIES):
        self._key = os.urandom(32)
        self._clock = clock
        self._tables = {name: _Table(max_entries) for name in ("fail", "daily", "other")}

    def _id(self, ip):
        unit = client_key(ip) or "unknown"
        return hmac.new(self._key, unit.encode(), hashlib.sha256).digest()[:16]

    def _table(self, bucket):
        return self._tables[TABLE_OF.get(bucket, "other")]

    def hit(self, bucket, ip, limit, window, cost=1.0):
        """Count one use. Returns 0 if within `limit` for this window, else the seconds until it ends."""
        now = int(self._clock())
        start = now - now % window
        table = self._table(bucket)
        key = (bucket, self._id(ip), start, window)
        if key not in table.counts and len(table.counts) >= table.max:
            table.prune(now)
        count = table.counts.get(key, 0.0) + cost
        table.counts[key] = count
        return 0 if count <= limit else start + window - now

    def over(self, bucket, ip, limit, window):
        """Without counting: seconds until the window ends if `ip` is already over `limit`, else 0."""
        now = int(self._clock())
        start = now - now % window
        count = self._table(bucket).counts.get((bucket, self._id(ip), start, window), 0.0)
        return start + window - now if count >= limit else 0

    def sweep(self):
        now = int(self._clock())
        for t in self._tables.values():
            t.prune(now)

    def __len__(self):
        return sum(len(t.counts) for t in self._tables.values())


def in_networks(ip, networks):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.version == 6 and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped        # ::ffff:198.51.100.7 is 198.51.100.7 for RELAY_BLOCKED_IPS too
    return any(addr in n for n in networks)
