"""A fake APNs for development and tests: HTTP/2 over TLS (it refuses HTTP/1.1, as Apple does), the same paths,
headers and error bodies. It keeps what it received in memory; GET /pushes lists it (the fake only).

Answers by device token prefix, so a test can pick a failure:
    dead...  410 Unregistered (timestamp now)      baad...  400 BadDeviceToken
    1111...  429 TooManyRequests                   5050...  503 ServiceUnavailable
    2222...  429 TooManyProviderTokenUpdates
    7777...  403 ExpiredProviderToken (once per token, then 200)
anything else 200, with an apns-id.

    python devtools/fake_apns.py --port 8443 --cert-dir /certs     # writes fake-apns.pem (cert) and its key
"""

import argparse
import asyncio
import datetime
import ipaddress
import json
import os
import time
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def make_cert(cert_dir, names=("localhost", "fake-apns")):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fake-apns")])
    now = datetime.datetime.now(datetime.timezone.utc)
    sans = [x509.DNSName(n) for n in names] + [x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(minutes=5))
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    os.makedirs(cert_dir, exist_ok=True)
    cert_path, key_path = os.path.join(cert_dir, "fake-apns.pem"), os.path.join(cert_dir, "fake-apns.key")
    with open(key_path, "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    with open(cert_path, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path


class FakeApns:
    def __init__(self, delay=0.0, clock=time.time):
        self.clock = clock
        self.pushes = []
        self.tokens_seen = set()      # provider tokens (JWTs) seen
        self.expired_once = set()
        self.delay = delay
        self.http_versions = set()
        self.max_concurrent = self._active = 0

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            while True:
                msg = await receive()
                if msg["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif msg["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        body = b""
        while True:
            msg = await receive()
            body += msg.get("body", b"")
            if not msg.get("more_body"):
                break
        self.http_versions.add(scope.get("http_version"))
        if scope["method"] == "GET" and scope["path"] == "/pushes":
            return await self._reply(send, 200, {"pushes": self.pushes})
        if scope.get("http_version") != "2":
            return await self._reply(send, 505, {"reason": "HTTP2Required"})
        if scope["method"] != "POST" or not scope["path"].startswith("/3/device/"):
            return await self._reply(send, 404, {"reason": "BadPath"})
        token = scope["path"][len("/3/device/"):]
        headers = {k.decode(): v.decode() for k, v in scope["headers"]}
        auth = headers.get("authorization", "")
        if not auth.startswith("bearer ") or auth.count(".") != 2:
            return await self._reply(send, 403, {"reason": "MissingProviderToken"})
        jwt = auth[len("bearer "):]
        self.tokens_seen.add(jwt)
        self._active += 1
        self.max_concurrent = max(self.max_concurrent, self._active)
        try:
            if self.delay:
                await asyncio.sleep(self.delay)
        finally:
            self._active -= 1
        now_ms = int(self.clock() * 1000)
        if token.startswith("dead"):
            return await self._reply(send, 410, {"reason": "Unregistered", "timestamp": now_ms})
        if token.startswith("baad"):
            return await self._reply(send, 400, {"reason": "BadDeviceToken"})
        if token.startswith("1111"):
            return await self._reply(send, 429, {"reason": "TooManyRequests"})
        if token.startswith("2222"):
            return await self._reply(send, 429, {"reason": "TooManyProviderTokenUpdates"})
        if token.startswith("5050"):
            return await self._reply(send, 503, {"reason": "ServiceUnavailable"}, {"retry-after": "7"})
        if token.startswith("7777") and token not in self.expired_once:
            self.expired_once.add(token)
            return await self._reply(send, 403, {"reason": "ExpiredProviderToken"})
        try:
            payload = json.loads(body)
        except ValueError:
            return await self._reply(send, 400, {"reason": "BadPayload"})
        self.pushes.append({"token": token, "topic": headers.get("apns-topic"),
                            "push_type": headers.get("apns-push-type"), "priority": headers.get("apns-priority"),
                            "expiration": headers.get("apns-expiration"), "collapse": headers.get("apns-collapse-id"),
                            "jwt": jwt, "payload": payload, "size": len(body)})
        return await self._reply(send, 200, None, {"apns-id": str(uuid.uuid4())})

    @staticmethod
    async def _reply(send, status, body, headers=None):
        raw = b"" if body is None else json.dumps(body).encode()
        hdrs = [(b"content-type", b"application/json")] + [(k.encode(), v.encode()) for k, v in (headers or {}).items()]
        await send({"type": "http.response.start", "status": status, "headers": hdrs})
        await send({"type": "http.response.body", "body": raw})


async def serve(app, port, cert, key, host="127.0.0.1", shutdown=None):
    from hypercorn.asyncio import serve as hserve
    from hypercorn.config import Config
    cfg = Config()
    cfg.bind = [f"{host}:{port}"]
    cfg.certfile, cfg.keyfile = cert, key
    cfg.alpn_protocols = ["h2"]
    cfg.accesslog = None
    cfg.errorlog = None
    await hserve(app, cfg, shutdown_trigger=shutdown)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=8443)
    ap.add_argument("--cert-dir", default="/certs")
    a = ap.parse_args()
    cert, key = make_cert(a.cert_dir)
    print(f"fake APNs on https://{a.host}:{a.port} (certificate {cert})", flush=True)
    asyncio.run(serve(FakeApns(), a.port, cert, key, host=a.host))


if __name__ == "__main__":
    main()
