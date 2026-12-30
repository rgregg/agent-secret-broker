"""Play the app against a local relay (RELAY_DEV_MODE=1 with this tool's test root), then push like a broker.

    python devtools/fake_device.py init  --state /tmp/fake-device      # the test root CA (root.pem, for the relay's
                                                                        # RELAY_DEV_APPATTEST_ROOT_FILE), a throwaway
                                                                        # APNs key (apns-dev.p8) and token.key
    python devtools/fake_device.py register --relay http://localhost:8080 --state /tmp/fake-device
    python devtools/fake_device.py push --relay http://localhost:8080 --state /tmp/fake-device [--kind clean]

`register` attests a new key and registers a made-up sandbox token; it prints the handle and keeps the push secret
in the state directory. `push` sends a random ciphertext in the right wire shape (it is not real HPKE: the relay
cannot tell, by design).
"""

import argparse
import base64
import hashlib
import json
import os
import sys
import time
import urllib.request

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fakeattest import FakeAppAttest  # noqa: E402

APP_ID = os.environ.get("FAKE_APP_ID", "ABCDE12345.com.example.asb-approver")


def _call(relay, method, path, body=None, headers=None):
    data = None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
    req = urllib.request.Request(relay + path, data=data, method=method,
                                 headers={"content-type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def _write_new(path, make):
    if not os.path.exists(path):
        with open(path, "wb") as f:
            f.write(make())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["init", "register", "push"])
    ap.add_argument("--relay", default="http://localhost:8080")
    ap.add_argument("--state", default="/tmp/fake-device")
    ap.add_argument("--kind", default="alert", choices=["alert", "clean"])
    a = ap.parse_args()
    os.makedirs(a.state, exist_ok=True)
    state_file = os.path.join(a.state, "state.json")
    if a.cmd == "init":
        # Idempotent: the test root CA, a throwaway APNs key and a relay secret for the local stack.
        if not os.path.exists(os.path.join(a.state, "root.pem")):
            FakeAppAttest().save(a.state)
        _write_new(os.path.join(a.state, "apns-dev.p8"), lambda: ec.generate_private_key(ec.SECP256R1())
                   .private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
        _write_new(os.path.join(a.state, "token.key"), lambda: base64.b64encode(os.urandom(32)))
        print(f"test root: {os.path.join(a.state, 'root.pem')}")
        return 0
    if a.cmd == "register":
        dev = FakeAppAttest.load(a.state).new_device(APP_ID, "development")
        _, c = _call(a.relay, "GET", "/v1/challenge")
        att = dev.attestation(hashlib.sha256(c["challenge"].encode()).digest())
        s, r = _call(a.relay, "POST", "/v1/attest", {"key_id": base64.b64encode(dev.key_id).decode(),
                                                    "attestation": base64.b64encode(att).decode(),
                                                    "challenge": c["challenge"]})
        print("attest:", s, r)
        _, c = _call(a.relay, "GET", "/v1/challenge")
        body = json.dumps({"apns_token": os.urandom(32).hex(), "environment": "sandbox",
                           "app_version": "0.0-dev"}).encode()
        s, r = _call(a.relay, "POST", "/v1/register", body, {
            "x-asb-key-id": base64.b64encode(dev.key_id).decode(), "x-asb-challenge": c["challenge"],
            "x-asb-assertion": base64.b64encode(dev.assertion(
                f"POST /v1/register\n{c['challenge']}\n".encode() + body)).decode()})
        print("register:", s, {"handle": r.get("handle")} if s == 201 else r)
        if s == 201:
            with open(state_file, "w") as f:
                json.dump({"handle": r["handle"], "secret": r["push_secret"]}, f)
        return 0 if s == 201 else 1
    with open(state_file) as f:
        st = json.load(f)
    ct = base64.b64encode(b"\x01" + os.urandom(32) + os.urandom(512 + 16)).decode()
    s, r = _call(a.relay, "POST", "/v1/push", {"handle": st["handle"], "kind": a.kind,
                                              "expires_at": int(time.time()) + 300, "ct": ct},
                 {"authorization": f"Bearer {st['secret']}"})
    print("push:", s, r)
    return 0 if s == 200 else 1


if __name__ == "__main__":
    sys.exit(main())
