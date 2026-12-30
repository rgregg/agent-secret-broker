"""The real entry point, as a container runs it: listens on $PORT, logs JSON lines, exits 0 soon after SIGTERM."""

import base64
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request

from helpers import APP_ID, HERE, apns_key
from test_h2 import free_port

RELAY_DIR = os.path.dirname(HERE)


class EntryPoint(unittest.TestCase):
    def test_serves_on_port_and_stops_cleanly_on_sigterm(self):
        port = free_port()
        with tempfile.TemporaryDirectory() as tmp:
            env = {"PATH": os.environ.get("PATH", ""), "PORT": str(port), "RELAY_HOST": "127.0.0.1",
                   "RELAY_DATABASE_URL": f"sqlite:///{tmp}/relay.db", "RELAY_APP_IDS": APP_ID,
                   "RELAY_APNS_TEAM_ID": "ABCDE12345", "RELAY_APNS_KEY_ID": "KEY1234567",
                   "RELAY_APNS_KEY": apns_key(), "RELAY_TOKEN_KEY": base64.b64encode(os.urandom(32)).decode()}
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
                self.assertEqual(body["status"], "ok")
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
