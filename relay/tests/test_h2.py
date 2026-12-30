"""The APNs client over real HTTP/2 and TLS (hypercorn fake APNs): concurrent streams, not one push at a time."""

import asyncio
import os
import socket
import ssl
import tempfile
import time
import unittest

from helpers import Clock, apns_key, fresh_database

from asb_relay.apns import ApnsClient, SharedProviderToken, load_signing_key
from asb_relay.store import Store
from fake_apns import FakeApns, make_cert, serve


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class RealHttp2(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        cert, key = make_cert(self._tmp.name)
        self.fake = FakeApns(delay=0.3)
        self.port = free_port()
        self._stop = asyncio.Event()
        self._server = asyncio.create_task(serve(self.fake, self.port, cert, key, shutdown=self._stop.wait))
        probe = ssl.create_default_context(cafile=cert)
        for _ in range(100):
            try:
                _r, w = await asyncio.open_connection("localhost", self.port, ssl=probe)
                w.close()
                await w.wait_closed()
                break
            except OSError:
                await asyncio.sleep(0.05)
        self.db = await fresh_database(self._tmp.name)
        store = Store(self.db, clock=Clock(time.time()))
        provider = SharedProviderToken(store, "ABCDE12345", "KEY1234567", load_signing_key(apns_key()),
                                       os.urandom(32))
        self.client = ApnsClient({"sandbox": f"https://localhost:{self.port}"}, provider, ca_file=cert)

    async def asyncTearDown(self):
        await self.client.close()
        self._stop.set()
        await self._server
        await self.db.close()
        self._tmp.cleanup()

    async def test_many_pushes_share_connections_as_concurrent_streams(self):
        n = 40
        start = time.monotonic()
        results = await asyncio.gather(*(
            self.client.send("sandbox", f"{i:064x}", "com.example.app", "alert", 10, 0, None, b'{"aps":{}}')
            for i in range(n)))
        elapsed = time.monotonic() - start
        self.assertEqual([r.status for r in results], [200] * n)
        self.assertEqual(self.fake.http_versions, {"2"})
        self.assertEqual(len(self.fake.pushes), n)
        # Serialized, 40 pushes at 0.3 s each would take 12 s.
        self.assertGreater(self.fake.max_concurrent, 10)
        self.assertLess(elapsed, 5)
        self.assertEqual(len(self.fake.tokens_seen), 1)

    async def test_unreachable_apns_is_status_zero_without_the_token_in_logs(self):
        client = ApnsClient({"sandbox": f"https://localhost:{free_port()}"}, self.client.provider,
                            ca_file=None, timeout=2)
        try:
            with self.assertLogs("asb_relay.apns", "WARNING") as logs:
                res = await client.send("sandbox", "ab" * 32, "com.example.app", "alert", 10, 0, None, b"{}")
        finally:
            await client.close()
        self.assertEqual((res.status, res.reason), (0, "network"))
        self.assertTrue(logs.output)
        self.assertNotIn("ab" * 32, "\n".join(logs.output))


class KeepAliveAndRetry(unittest.IsolatedAsyncioTestCase):
    """Idle connections stay open, and a dropped kept-open connection is retried once (never a timeout)."""

    async def asyncSetUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db = await fresh_database(self._tmp.name)
        store = Store(self.db, clock=Clock(time.time()))
        self.provider = SharedProviderToken(store, "ABCDE12345", "KEY1234567", load_signing_key(apns_key()),
                                            os.urandom(32))
        self.calls = 0
        self.fail_with = []

    async def asyncTearDown(self):
        await self.db.close()
        self._tmp.cleanup()

    def client(self):
        import httpx

        def handler(request):
            self.calls += 1
            if self.fail_with:
                raise self.fail_with.pop(0)("simulated", request=request)
            return httpx.Response(200)
        return ApnsClient({"sandbox": "https://apns.invalid"}, self.provider, transport=httpx.MockTransport(handler))

    async def send(self, client):
        try:
            return await client.send("sandbox", "ab" * 32, "com.example.app", "alert", 10, 0, None, b"{}")
        finally:
            await client.close()

    def test_idle_connections_are_kept_an_hour(self):
        from asb_relay.apns import KEEPALIVE_S
        client = ApnsClient({"sandbox": "https://apns.invalid"}, self.provider)
        pool = client._clients["sandbox"]._transport._pool
        self.assertEqual(pool._keepalive_expiry, KEEPALIVE_S)
        self.assertGreaterEqual(KEEPALIVE_S, 3600)

    async def test_a_dropped_connection_is_retried_once(self):
        import httpx
        self.fail_with = [httpx.RemoteProtocolError]
        self.assertEqual((await self.send(self.client())).status, 200)
        self.assertEqual(self.calls, 2)

    async def test_retried_only_once(self):
        import httpx
        self.fail_with = [httpx.WriteError, httpx.RemoteProtocolError]
        res = await self.send(self.client())
        self.assertEqual((res.status, res.reason, self.calls), (0, "network", 2))

    async def test_timeouts_and_read_errors_are_not_retried(self):
        import httpx
        for exc, reason in ((httpx.ReadTimeout, "timeout"), (httpx.ReadError, "network")):
            self.calls, self.fail_with = 0, [exc]
            res = await self.send(self.client())
            self.assertEqual((res.status, res.reason, self.calls), (0, reason, 1))
