"""Storage: Postgres (any instance count) or SQLite (one instance: local development, a single self-hosted box).

Every write that more than one instance may race on is one atomic statement: an upsert, a compare-and-set
`UPDATE ... WHERE`, or `DELETE ... RETURNING`. So the SQL is the same on both, with `?` placeholders (rewritten to
`%s` for psycopg) and no multi-statement transactions.

What is stored: App Attest public keys and counters, handles (APNs token, environment, topic, a SHA-256 of the push
secret, times, counters), spent challenges, rate-limit counters keyed by handle or key id (never an IP), the
encrypted provider token, a shared APNs back-off time, and kill-switch entries. No payload is ever stored.
"""

import asyncio
import sqlite3
import time

SCHEMA_VERSION = 1

CLOCK_SKEW_S = 60                        # the most two instances' clocks may differ (challenges)
SPENT_CHALLENGE_GRACE = 2 * CLOCK_SKEW_S  # kept this long past expiry: more than any accepted skew

_TABLES = [
    """CREATE TABLE IF NOT EXISTS attested_keys (
        key_id TEXT PRIMARY KEY, public_key {blob} NOT NULL, app_id TEXT NOT NULL, environment TEXT NOT NULL,
        counter BIGINT NOT NULL, created BIGINT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS handles (
        handle TEXT PRIMARY KEY, key_id TEXT NOT NULL, apns_token TEXT NOT NULL, apns_env TEXT NOT NULL,
        topic TEXT NOT NULL, secret_hash {blob} NOT NULL, app_version TEXT NOT NULL, created BIGINT NOT NULL,
        refreshed BIGINT NOT NULL, token_changed BIGINT NOT NULL, backoff_until BIGINT NOT NULL DEFAULT 0,
        pushes BIGINT NOT NULL DEFAULT 0)""",
    "CREATE INDEX IF NOT EXISTS handles_key ON handles (key_id)",
    "CREATE INDEX IF NOT EXISTS handles_refreshed ON handles (refreshed)",
    # Challenges are stateless (signed, server.py); only a used one is written, until it would have expired.
    "CREATE TABLE IF NOT EXISTS spent_challenges (challenge TEXT PRIMARY KEY, expires BIGINT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS spent_challenges_expires ON spent_challenges (expires)",
    """CREATE TABLE IF NOT EXISTS rate_counters (
        bucket TEXT NOT NULL, win_start BIGINT NOT NULL, count {real} NOT NULL, PRIMARY KEY (bucket, win_start))""",
    "CREATE INDEX IF NOT EXISTS rate_counters_win_start ON rate_counters (win_start)",
    """CREATE TABLE IF NOT EXISTS provider_token (
        key_id TEXT PRIMARY KEY, version BIGINT NOT NULL, issued_at BIGINT NOT NULL, sealed {blob} NOT NULL)""",
    "CREATE TABLE IF NOT EXISTS relay_state (name TEXT PRIMARY KEY, value BIGINT NOT NULL)",
    """CREATE TABLE IF NOT EXISTS blocks (
        kind TEXT NOT NULL, value TEXT NOT NULL, created BIGINT NOT NULL, note TEXT NOT NULL,
        PRIMARY KEY (kind, value))""",
    "CREATE TABLE IF NOT EXISTS schema_version (id INTEGER PRIMARY KEY CHECK (id = 1), version INTEGER NOT NULL)",
    "INSERT INTO schema_version (id, version) VALUES (1, {version}) ON CONFLICT (id) DO NOTHING",
]
BLOCK_KINDS = ("handle", "key", "app_version")
HANDLE_COLS = ("handle, key_id, apns_token, apns_env, topic, secret_hash, app_version, created, refreshed, "
               "token_changed, backoff_until, pushes")


class Database:
    """The few calls the relay makes. Rows come back as tuples."""

    dialect = None

    async def execute(self, sql, params=()):          # -> rows affected
        raise NotImplementedError

    async def fetchone(self, sql, params=()):
        raise NotImplementedError

    async def fetchall(self, sql, params=()):
        raise NotImplementedError

    async def close(self):
        pass


class SqliteDatabase(Database):
    dialect = "sqlite"

    def __init__(self, path):
        self._conn = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA busy_timeout=5000")
        self._lock = asyncio.Lock()

    async def _run(self, fn):
        async with self._lock:
            return await asyncio.to_thread(fn)

    async def execute(self, sql, params=()):
        return await self._run(lambda: self._conn.execute(sql, params).rowcount)

    async def fetchone(self, sql, params=()):
        return await self._run(lambda: self._conn.execute(sql, params).fetchone())

    async def fetchall(self, sql, params=()):
        return await self._run(lambda: self._conn.execute(sql, params).fetchall())

    async def migrate(self):
        for t in _TABLES:
            await self.execute(t.format(blob="BLOB", real="REAL", version=SCHEMA_VERSION))

    async def close(self):
        await self._run(self._conn.close)


class PostgresDatabase(Database):
    dialect = "postgres"
    MIGRATE_LOCK = 0x41534252   # "ASBR": one instance migrates at a time

    def __init__(self, url, min_size=1, max_size=10):
        from psycopg_pool import AsyncConnectionPool
        # Managed Postgres (Neon, Supabase, Cloud SQL) drops idle connections: check each one on checkout, recycle
        # idle and old ones, and keep TCP keepalives on.
        self._pool = AsyncConnectionPool(url, min_size=min_size, max_size=max_size, open=False,
                                         check=AsyncConnectionPool.check_connection, max_idle=60, max_lifetime=1800,
                                         kwargs={"autocommit": True, "keepalives": 1, "keepalives_idle": 30,
                                                 "keepalives_interval": 10, "keepalives_count": 3})

    async def open(self):
        await self._pool.open(wait=True, timeout=30)

    @staticmethod
    def _sql(sql):
        return sql.replace("?", "%s")

    async def execute(self, sql, params=()):
        async with self._pool.connection() as conn:
            cur = await conn.execute(self._sql(sql), params)
            return cur.rowcount

    async def fetchone(self, sql, params=()):
        async with self._pool.connection() as conn:
            cur = await conn.execute(self._sql(sql), params)
            return await cur.fetchone()

    async def fetchall(self, sql, params=()):
        async with self._pool.connection() as conn:
            cur = await conn.execute(self._sql(sql), params)
            return await cur.fetchall()

    async def migrate(self):
        async with self._pool.connection() as conn:
            await conn.execute("SELECT pg_advisory_lock(%s)", (self.MIGRATE_LOCK,))
            try:
                for t in _TABLES:
                    await conn.execute(t.format(blob="BYTEA", real="DOUBLE PRECISION", version=SCHEMA_VERSION))
            finally:
                await conn.execute("SELECT pg_advisory_unlock(%s)", (self.MIGRATE_LOCK,))

    async def close(self):
        await self._pool.close()


async def open_database(url):
    if url.startswith("sqlite:///"):
        db = SqliteDatabase(url[len("sqlite:///") - 1:] if url.startswith("sqlite:////") else url[len("sqlite:///"):])
    else:
        db = PostgresDatabase(url)
        await db.open()
    await db.migrate()      # creates the tables and the one schema_version row, under Postgres's advisory lock
    return db


class Store:
    """The relay's data, over a Database."""

    def __init__(self, db, clock=time.time):
        self.db, self.clock = db, clock

    def now(self):
        return int(self.clock())

    # -- challenges ------------------------------------------------------------------------------------------
    async def spend_challenge(self, challenge, expires):
        """True the first time any instance spends this (already verified) challenge."""
        return await self.db.execute(
            "INSERT INTO spent_challenges (challenge, expires) VALUES (?, ?) ON CONFLICT (challenge) DO NOTHING",
            (challenge, int(expires))) == 1

    # -- attested keys ---------------------------------------------------------------------------------------
    async def add_key(self, key_id, public_key, app_id, environment):
        """False if the key id is already known (an attestation is used once)."""
        n = await self.db.execute(
            "INSERT INTO attested_keys (key_id, public_key, app_id, environment, counter, created) "
            "VALUES (?, ?, ?, ?, 0, ?) ON CONFLICT (key_id) DO NOTHING",
            (key_id, public_key, app_id, environment, self.now()))
        return n == 1

    async def get_key(self, key_id):
        row = await self.db.fetchone(
            "SELECT key_id, public_key, app_id, environment, counter FROM attested_keys WHERE key_id = ?", (key_id,))
        if row is None:
            return None
        return {"key_id": row[0], "public_key": bytes(row[1]), "app_id": row[2], "environment": row[3],
                "counter": row[4]}

    async def advance_counter(self, key_id, counter):
        """Store an assertion's counter if it is still above the stored one: the compare-and-set that makes a
        replayed (or concurrently reused) assertion fail on every instance."""
        n = await self.db.execute("UPDATE attested_keys SET counter = ? WHERE key_id = ? AND counter < ?",
                                  (counter, key_id, counter))
        return n == 1

    # -- handles ---------------------------------------------------------------------------------------------
    @staticmethod
    def _handle(row):
        if row is None:
            return None
        d = dict(zip([c.strip() for c in HANDLE_COLS.split(",")], row, strict=True))
        d["secret_hash"] = bytes(d["secret_hash"])
        return d

    async def add_handle(self, handle, key_id, token, env, topic, secret_hash, app_version):
        now = self.now()
        await self.db.execute(
            f"INSERT INTO handles ({HANDLE_COLS}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0)",
            (handle, key_id, token, env, topic, secret_hash, app_version, now, now, now))

    async def get_handle(self, handle):
        return self._handle(await self.db.fetchone(f"SELECT {HANDLE_COLS} FROM handles WHERE handle = ?", (handle,)))

    async def handles_of_key(self, key_id):
        rows = await self.db.fetchall(
            f"SELECT {HANDLE_COLS} FROM handles WHERE key_id = ? ORDER BY created, handle", (key_id,))
        return [self._handle(r) for r in rows]

    async def refresh_handle(self, handle, key_id, token, app_version):
        now = self.now()
        return await self.db.execute(
            "UPDATE handles SET token_changed = CASE WHEN apns_token = ? THEN token_changed ELSE ? END, "
            "apns_token = ?, app_version = ?, refreshed = ? WHERE handle = ? AND key_id = ?",
            (token, now, token, app_version, now, handle, key_id)) == 1

    async def delete_handle(self, handle, key_id=None):
        if key_id is None:
            return await self.db.execute("DELETE FROM handles WHERE handle = ?", (handle,)) == 1
        return await self.db.execute("DELETE FROM handles WHERE handle = ? AND key_id = ?", (handle, key_id)) == 1

    async def delete_if_stale(self, handle, token, gone_at):
        """Apple said `token` is gone since `gone_at` (seconds): delete the handle if it still has that token and
        it did not change after that (the broker's DeviceStore.remove_if_stale rule). A handle refreshed to a new
        token meanwhile is never deleted by an answer about the old one."""
        return await self.db.execute(
            "DELETE FROM handles WHERE handle = ? AND apns_token = ? AND token_changed <= ?",
            (handle, token, int(gone_at))) == 1

    async def trim_handles(self, key_id, keep, others):
        """Keep `keep` and the `others` newest other handles of `key_id`; delete the rest. One statement, run after
        the insert, so concurrent registrations cannot leave more than the cap."""
        return await self.db.execute(
            "DELETE FROM handles WHERE key_id = ? AND handle <> ? AND handle NOT IN ("
            "SELECT handle FROM handles WHERE key_id = ? AND handle <> ? ORDER BY created DESC, handle DESC LIMIT ?)",
            (key_id, keep, key_id, keep, others))

    async def set_handle_backoff(self, handle, until):
        await self.db.execute("UPDATE handles SET backoff_until = ? WHERE handle = ?", (int(until), handle))

    async def count_push(self, handle):
        await self.db.execute("UPDATE handles SET pushes = pushes + 1 WHERE handle = ?", (handle,))

    # -- rate counters ---------------------------------------------------------------------------------------
    async def hit(self, bucket, window, cost=1.0):
        """Add `cost` to `bucket` in the current fixed window of `window` seconds. Returns (count, seconds until
        the window ends). Atomic across instances."""
        now = self.now()
        start = now - now % window
        row = await self.db.fetchone(
            "INSERT INTO rate_counters (bucket, win_start, count) VALUES (?, ?, ?) "
            "ON CONFLICT (bucket, win_start) DO UPDATE SET count = rate_counters.count + excluded.count "
            "RETURNING count", (bucket, start, float(cost)))
        return float(row[0]), start + window - now

    # -- shared state ----------------------------------------------------------------------------------------
    async def get_state(self, name):
        row = await self.db.fetchone("SELECT value FROM relay_state WHERE name = ?", (name,))
        return row[0] if row else 0

    async def raise_state(self, name, value):
        """Set `name` to `value` unless it is already higher."""
        await self.db.execute(
            "INSERT INTO relay_state (name, value) VALUES (?, ?) ON CONFLICT (name) DO UPDATE SET value = "
            "CASE WHEN excluded.value > relay_state.value THEN excluded.value ELSE relay_state.value END",
            (name, int(value)))

    # -- provider token --------------------------------------------------------------------------------------
    async def get_provider_token(self, key_id):
        """(version, issued_at, sealed) of this APNs key id's token, or None."""
        row = await self.db.fetchone("SELECT version, issued_at, sealed FROM provider_token WHERE key_id = ?",
                                     (key_id,))
        return None if row is None else (row[0], row[1], bytes(row[2]))

    async def swap_provider_token(self, key_id, expected_version, issued_at, sealed):
        """Compare-and-set on the row's version: store the new token only if the row is still the one this instance
        read (`expected_version`, or None for no row). Each swap bumps the version, so two instances writing in the
        same second cannot both win. True if this instance's token won."""
        if expected_version is None:
            n = await self.db.execute(
                "INSERT INTO provider_token (key_id, version, issued_at, sealed) VALUES (?, 1, ?, ?) "
                "ON CONFLICT (key_id) DO NOTHING", (key_id, issued_at, sealed))
        else:
            n = await self.db.execute(
                "UPDATE provider_token SET version = version + 1, issued_at = ?, sealed = ? "
                "WHERE key_id = ? AND version = ?", (issued_at, sealed, key_id, expected_version))
        return n == 1

    # -- kill switch -----------------------------------------------------------------------------------------
    async def block(self, kind, value, note=""):
        if kind not in BLOCK_KINDS:
            raise ValueError("kind")
        await self.db.execute("INSERT INTO blocks (kind, value, created, note) VALUES (?, ?, ?, ?) "
                              "ON CONFLICT (kind, value) DO NOTHING", (kind, value, self.now(), note[:200]))

    async def unblock(self, kind, value):
        return await self.db.execute("DELETE FROM blocks WHERE kind = ? AND value = ?", (kind, value)) == 1

    async def blocks(self):
        return await self.db.fetchall("SELECT kind, value, created, note FROM blocks ORDER BY kind, value")

    async def is_blocked(self, **kinds):
        """is_blocked(handle=..., key=..., app_version=...): True if any given value is on the list."""
        for kind, value in kinds.items():
            if value and await self.db.fetchone("SELECT 1 FROM blocks WHERE kind = ? AND value = ?", (kind, value)):
                return True
        return False

    # -- housekeeping ----------------------------------------------------------------------------------------
    async def sweep(self, handle_max_age):
        """Drop expired challenges, old rate windows, and handles not refreshed for `handle_max_age` seconds.
        Safe to run on every instance at once."""
        now = self.now()
        # Keep a spent challenge past its expiry by more than any clock difference between instances: one whose
        # clock is behind still takes the challenge as unexpired, and must still find it spent.
        await self.db.execute("DELETE FROM spent_challenges WHERE expires < ?", (now - SPENT_CHALLENGE_GRACE,))
        await self.db.execute("DELETE FROM rate_counters WHERE win_start < ?", (now - 2 * 86400,))
        return await self.db.execute("DELETE FROM handles WHERE refreshed < ?", (now - handle_max_age,))
