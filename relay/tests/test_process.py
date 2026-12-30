"""The real entry point, as a container runs it: listens on $PORT, logs JSON lines, exits 0 soon after SIGTERM."""

import base64
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request

from helpers import APP_ID, HERE, apns_key, make_config
from test_h2 import free_port

RELAY_DIR = os.path.dirname(HERE)


class EntryPoint(unittest.TestCase):
    def test_serves_on_port_and_stops_cleanly_on_sigterm(self):
        port = free_port()
        with tempfile.TemporaryDirectory() as tmp:
            env = {"PATH": os.environ.get("PATH", ""), "PORT": str(port), "RELAY_HOST": "127.0.0.1",
                   "RELAY_DATABASE_URL": f"sqlite:///{tmp}/relay.db", "RELAY_APP_IDS": APP_ID,
                   "RELAY_APNS_TEAM_ID": "ABCDE12345", "RELAY_APNS_KEY_ID": "KEY1234567",
                   "RELAY_APNS_KEY": apns_key(), "RELAY_TOKEN_KEY": base64.b64encode(os.urandom(32)).decode(),
                   "RELAY_GIT_SHA": "0123abc"}
            proc = subprocess.Popen([sys.executable, "-m", "asb_relay"], cwd=RELAY_DIR, env=env,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            try:
                body = None
                for _ in range(100):
                    try:
                        with urllib.request.urlopen(f"http://127.0.0.1:{port}/v1/health", timeout=1) as r:
                            body = json.loads(r.read())
                        break
                    except OSError:
                        time.sleep(0.1)
                self.assertEqual((body["status"], body["git_sha"]), ("ok", "0123abc"))
                with self.assertRaises(urllib.error.HTTPError) as e:
                    urllib.request.urlopen(urllib.request.Request(f"http://127.0.0.1:{port}/v1/push", data=b"{}"))
                self.assertEqual(e.exception.code, 401)
                proc.send_signal(signal.SIGTERM)
                self.assertEqual(proc.wait(timeout=10), 0)
            finally:
                if proc.poll() is None:
                    proc.kill()
            with proc.stdout:
                lines = [ln for ln in proc.stdout.read().decode().splitlines() if ln.strip()]
        records = [json.loads(ln) for ln in lines]       # every line is JSON
        self.assertIn({"route": "/v1/health", "status": 200}, [{k: r.get(k) for k in ("route", "status")}
                                                               for r in records])
        self.assertNotIn("127.0.0.1", "\n".join(lines))         # the client's address is never logged
        access = [r for r in records if r.get("route")]
        self.assertTrue(access and all(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", r["time"]) for r in access))


class Cleanup(unittest.IsolatedAsyncioTestCase):
    async def test_cleanup_waits_for_a_running_sweep_before_closing_the_database(self):
        import asyncio

        from asb_relay.__main__ import build
        from asb_relay.server import RELAY
        with tempfile.TemporaryDirectory() as tmp:
            app = await build(make_config(database_url=f"sqlite:///{tmp}/relay.db", apns_key_pem=apns_key()))
            relay = app[RELAY]
            order, started = [], asyncio.Event()

            async def sweeper():          # a sweep caught mid-query by SIGTERM
                try:
                    started.set()
                    await asyncio.Event().wait()
                finally:
                    await asyncio.sleep(0)
                    order.append("sweep done" if (await relay.store.db.fetchone("SELECT 1"))[0] == 1 else "?")

            relay.sweeper = sweeper
            app.freeze()
            await app.startup()
            await started.wait()
            await app.shutdown()
            await app.cleanup()
            self.assertEqual(order, ["sweep done"])

    async def test_cleanup_without_startup(self):
        from asb_relay.__main__ import build
        with tempfile.TemporaryDirectory() as tmp:
            app = await build(make_config(database_url=f"sqlite:///{tmp}/relay.db", apns_key_pem=apns_key()))
            app.freeze()
            await app.cleanup()
