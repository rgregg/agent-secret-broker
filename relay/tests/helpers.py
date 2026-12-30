"""Shared test setup: a relay on a fresh database (SQLite, or Postgres when RELAY_TEST_DATABASE_URL is set), a
fake clock, the fake App Attest CA and an in-process fake APNs."""

import base64
import datetime
import hashlib
import json
import logging
import os
import sys
import tempfile
import unittest

import httpx
from aiohttp.test_utils import TestClient, TestServer
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "devtools"))

from asb_relay.apns import ApnsClient, SharedProviderToken  # noqa: E402
from asb_relay.config import Config  # noqa: E402
from asb_relay.server import Relay, client_data, make_app  # noqa: E402
from asb_relay.store import Store, open_database  # noqa: E402
from fake_apns import FakeApns  # noqa: E402
from fakeattest import FakeAppAttest  # noqa: E402

APP_ID = "ABCDE12345.com.example.asb-approver"
TABLES = ("attested_keys", "handles", "spent_challenges", "rate_counters", "provider_token", "relay_state", "blocks")
T0 = 1_900_000_000


class Clock:
    def __init__(self, t=T0):
        self.t = float(t)

    def __call__(self):
        return self.t

    def advance(self, s):
        self.t += s


class FakeApnsNoH2(FakeApns):
    """The fake APNs over httpx's in-process ASGI transport (HTTP/1.1 there); test_h2.py covers real HTTP/2."""

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            scope = {**scope, "http_version": "2"}
        return await super().__call__(scope, receive, send)


def apns_key():
    return ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()


async def fresh_database(tmpdir):
    url = os.environ.get("RELAY_TEST_DATABASE_URL") or f"sqlite:///{tmpdir}/relay.db"
    db = await open_database(url)
    if db.dialect == "postgres":
        for t in TABLES:
            await db.execute(f"DELETE FROM {t}")
    return db


def make_config(**over):
    cfg = Config(database_url="sqlite:///unused", app_ids=[APP_ID], team_id="ABCDE12345", key_id="KEY1234567",
                 apns_key_pem=apns_key(), token_key=os.urandom(32))
    cfg.apns_urls = {"production": "https://fake-apns.invalid", "sandbox": "https://fake-apns-sandbox.invalid"}
    for k, v in over.items():
        setattr(cfg, k, v)
    return cfg


class RelayCase(unittest.IsolatedAsyncioTestCase):
    """A relay with its own database, clock, fake CA and fake APNs. `self.client` talks to it."""

    async def asyncSetUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.clock = Clock()
        self.db = await fresh_database(self._tmp.name)
        self.store = Store(self.db, clock=self.clock)
        self.ca = FakeAppAttest(now=datetime.datetime.fromtimestamp(T0, datetime.timezone.utc))
        self.fake = FakeApnsNoH2(clock=self.clock)
        self.cfg = make_config()
        self.relay = self.make_relay(self.cfg)
        self.client = TestClient(TestServer(make_app(self.relay), access_log=None))   # as __main__ runs it
        await self.client.start_server()
        self.logs = []
        handler = logging.Handler()
        handler.emit = lambda rec: self.logs.append(rec.getMessage())
        root = logging.getLogger()
        self._old_level = root.level
        root.setLevel(logging.INFO)              # the relay's default level
        root.addHandler(handler)
        self._handler = handler

    def make_relay(self, cfg, store=None):
        from asb_relay.apns import load_signing_key
        store = store or self.store
        provider = SharedProviderToken(store, cfg.team_id, cfg.key_id, load_signing_key(cfg.apns_key_pem),
                                       cfg.token_key, clock=self.clock)
        apns = ApnsClient(cfg.apns_urls, provider, transport=httpx.ASGITransport(app=self.fake))
        return Relay(cfg, store, apns, clock=self.clock, roots=[self.ca.root])

    async def asyncTearDown(self):
        logging.getLogger().removeHandler(self._handler)
        logging.getLogger().setLevel(self._old_level)
        await self.client.close()
        await self.relay.apns.close()
        await self.db.close()
        self._tmp.cleanup()

    # -- the app's side ------------------------------------------------------------------------------------
    async def challenge(self):
        r = await self.client.get("/v1/challenge")
        self.assertEqual(r.status, 200)
        return (await r.json())["challenge"]

    async def attest(self, device=None, environment="development"):
        device = device or self.ca.new_device(APP_ID, environment)
        c = await self.challenge()
        att = device.attestation(hashlib.sha256(c.encode()).digest())
        r = await self.client.post("/v1/attest", json={"key_id": base64.b64encode(device.key_id).decode(),
                                                       "attestation": base64.b64encode(att).decode(),
                                                       "challenge": c})
        self.assertEqual(r.status, 201, await r.text())
        return device

    async def app_call(self, path, device, body, challenge=None, assertion=None):
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        c = challenge or await self.challenge()
        a = assertion or device.assertion(client_data("POST", path, c, raw))
        return await self.client.post(path, data=raw, headers={
            "content-type": "application/json", "x-asb-key-id": base64.b64encode(device.key_id).decode(),
            "x-asb-challenge": c, "x-asb-assertion": base64.b64encode(a).decode()})

    async def register(self, device=None, token=None, environment="sandbox", version="1.0 (42)"):
        device = device or await self.attest()
        token = token or os.urandom(32).hex()
        r = await self.app_call("/v1/register", device, {"apns_token": token, "environment": environment,
                                                         "app_version": version})
        self.assertEqual(r.status, 201, await r.text())
        got = await r.json()
        return device, got["handle"], got["push_secret"], token

    # -- the broker's side ---------------------------------------------------------------------------------
    @staticmethod
    def ct(size=560):
        return base64.b64encode(b"\x01" + os.urandom(size - 1)).decode()

    async def push(self, handle, secret, kind="alert", ct=None, expires_at=None, collapse=None, **extra):
        body = {"handle": handle, "kind": kind, "ct": ct or self.ct(),
                "expires_at": int(self.clock()) + 300 if expires_at is None else expires_at, **extra}
        if collapse is not None:
            body["collapse"] = collapse
        return await self.client.post("/v1/push", json=body, headers={"authorization": f"Bearer {secret}"})
