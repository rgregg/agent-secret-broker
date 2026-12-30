"""APNs: the provider token every instance shares, and an HTTP/2 client with many concurrent streams.

Provider token. Apple refuses a token renewed more often than every 20 minutes (TooManyProviderTokenUpdates) and
one older than 60. A relay that restarts, cold-starts or runs as several instances must not mint its own each time,
so the current token is kept in the database, sealed with ChaCha20-Poly1305 under RELAY_TOKEN_KEY (a secret the
database does not hold: a token alone lets anyone push through Apple for up to an hour). Every instance uses the
stored one until it is 50 minutes old; renewal is a compare-and-set, so when two instances renew at once one token
wins and the other instance drops its own before it ever reaches Apple.

Client. One httpx AsyncClient per APNs environment, HTTP/2 only, so pushes from every broker share a few
long-lived connections as concurrent streams (the broker's H2Sender serializes per host: right for one broker,
wrong for a relay). Proxies and environment settings are ignored.
"""

import asyncio
import base64
import json
import logging
import os
import ssl
import time

import certifi
import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

log = logging.getLogger("asb_relay.apns")


def quiet_libraries():
    """httpx logs every request line at INFO, with the URL (so the device token); h2 and hpack log frames at DEBUG.
    Keep them at WARNING whatever the root level."""
    for name in ("httpx", "httpcore", "hpack", "h2", "aiohttp.access", "asyncio", "psycopg", "psycopg.pool"):
        logging.getLogger(name).setLevel(logging.WARNING)


quiet_libraries()

JWT_MAX_AGE_S = 50 * 60
TOKEN_RENEW_MIN_S = 20 * 60
CLOCK_SKEW_S = 60
SEND_TIMEOUT_S = 10
TOKEN_REASONS = ("ExpiredProviderToken", "InvalidProviderToken")
# Keep idle APNs connections open (httpx's default closes them after 5 s, so nearly every push would open a new
# TLS connection, which Apple treats as a reason to throttle). Apple closes idle ones itself; see RETRY_ERRORS.
KEEPALIVE_S = 3600.0
# Failures before Apple took the request, as on a kept-open connection Apple has since closed: retried once on a new
# connection (as the broker's H2Sender does). Never a timeout or a read error: Apple may have taken the push.
RETRY_ERRORS = (httpx.RemoteProtocolError, httpx.WriteError, httpx.ConnectError)
MAX_PAYLOAD = 4096


def _b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def load_signing_key(pem):
    key = serialization.load_pem_private_key(pem.encode() if isinstance(pem, str) else pem, password=None)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError("the APNs key must be a P-256 .p8")
    return key


def make_jwt(team_id, key_id, key, iat):
    head = _b64(json.dumps({"alg": "ES256", "kid": key_id}, separators=(",", ":")).encode())
    body = _b64(json.dumps({"iss": team_id, "iat": int(iat)}, separators=(",", ":")).encode())
    der = key.sign(f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return f"{head}.{body}.{_b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


class ProviderTokenError(Exception):
    """No usable provider token right now (unreadable stored token too young to replace, or a lost race whose
    winner cannot be read): the push answers 503, and an operator should look (logged as an error)."""


class SharedProviderToken:
    """One stored token per APNs key id (so a rolling key rotation runs both keys side by side, each with its own
    row), replaced only by a compare-and-set on the row's version."""

    def __init__(self, store, team_id, key_id, signing_key, token_key, clock=time.time):
        self.store, self.team_id, self.key_id = store, team_id, key_id
        self._key, self._aead, self._clock = signing_key, ChaCha20Poly1305(token_key), clock
        self._lock = asyncio.Lock()
        self._token, self._at = None, 0
        self.minted = 0           # tokens this instance stored (tests and logs)

    def _aad(self, issued_at):
        return f"asb-relay/provider-token/1|{self.team_id}|{self.key_id}|{int(issued_at)}".encode()

    def seal(self, token, issued_at):
        nonce = os.urandom(12)
        return nonce + self._aead.encrypt(nonce, token.encode(), self._aad(issued_at))

    def _unseal(self, issued_at, sealed):
        try:
            return self._aead.decrypt(sealed[:12], sealed[12:], self._aad(issued_at)).decode()
        except Exception:   # noqa: BLE001 -- a wrong relay secret or a tampered row: treat as no token
            return None

    def _fresh(self, at, now):
        return at - CLOCK_SKEW_S <= now and now - at < JWT_MAX_AGE_S

    async def _load(self):
        """(token or None, issued_at or None, version or None) of this key id's stored row."""
        row = await self.store.get_provider_token(self.key_id)
        if row is None:
            return None, None, None
        version, at, sealed = row
        return self._unseal(at, sealed), at, version

    async def get(self):
        """(token, issued_at). Raises ProviderTokenError."""
        now = int(self._clock())
        if self._token is not None and self._fresh(self._at, now):
            return self._token, self._at
        async with self._lock:
            now = int(self._clock())
            if self._token is not None and self._fresh(self._at, now):
                return self._token, self._at
            token, at, version = await self._load()
            if token is not None and self._fresh(at, now):
                self._token, self._at = token, at
                return token, at
            if token is None and at is not None and now - at < TOKEN_RENEW_MIN_S:
                # Someone stored a token we cannot read, minutes ago. Replacing it would be a renewal Apple
                # refuses as too frequent, for every instance in turn: stop and say so.
                log.error("stored provider token unreadable: is RELAY_TOKEN_KEY the same on every instance?")
                raise ProviderTokenError()
            return await self._mint(version, now)

    async def _mint(self, version, now):
        token = make_jwt(self.team_id, self.key_id, self._key, now)
        if await self.store.swap_provider_token(self.key_id, version, now, self.seal(token, now)):
            self.minted += 1
            log.info("provider token renewed")
            self._token, self._at = token, now
            return token, now
        # Another instance renewed first: use its token, never ours.
        token, at, _v = await self._load()
        if token is None or not self._fresh(at, now):
            log.error("provider token race lost and the winner is unreadable: is RELAY_TOKEN_KEY the same everywhere?")
            raise ProviderTokenError()
        self._token, self._at = token, at
        return token, at

    async def renew(self, refused_at):
        """Apple refused the token issued at `refused_at`. Renew it unless the newest token we know of (that one,
        or a stored one) is younger than TOKEN_RENEW_MIN_S: a new one would be refused as too frequent, and a wrong
        key id fails every time. True if the next `get` gives a different token."""
        async with self._lock:
            now = int(self._clock())
            token, at, version = await self._load()
            if at is not None and at != refused_at and token is not None and self._fresh(at, now):
                self._token, self._at = token, at     # someone already renewed it
                return True
            newest = max(refused_at or 0, at or 0)
            if now - newest < TOKEN_RENEW_MIN_S:
                log.error("apns refused a provider token younger than 20 minutes: check the APNs key and key id")
                return False
            self._token = None
            try:
                await self._mint(version, now)
            except ProviderTokenError:
                return False
            return True


class ApnsResult:
    __slots__ = ("status", "reason", "timestamp", "retry_after", "token_at")

    def __init__(self, status, reason=None, timestamp=None, retry_after=None, token_at=None):
        self.status, self.reason, self.timestamp, self.retry_after = status, reason, timestamp, retry_after
        self.token_at = token_at     # when the provider token this push used was issued

    def __repr__(self):
        return f"ApnsResult({self.status}, {self.reason})"


class ApnsClient:
    def __init__(self, urls, provider, ca_file=None, transport=None, timeout=SEND_TIMEOUT_S):
        self.urls, self.provider = urls, provider
        # certifi's roots, not ones named by SSL_CERT_FILE or SSL_CERT_DIR (trust_env=False covers proxies only).
        verify = ssl.create_default_context(cafile=ca_file or certifi.where())
        self._clients = {}
        for env, url in urls.items():
            kw = {"transport": transport} if transport is not None else {"verify": verify}
            self._clients[env] = httpx.AsyncClient(
                base_url=url, http1=False, http2=True, trust_env=False, follow_redirects=False,
                timeout=timeout, limits=httpx.Limits(max_connections=4, max_keepalive_connections=4,
                                                     keepalive_expiry=KEEPALIVE_S), **kw)

    async def close(self):
        for c in self._clients.values():
            await c.aclose()

    async def send(self, env, token, topic, push_type, priority, expiration, collapse, body):
        """POST one push. Returns an ApnsResult; status 0 means it never got an answer (network or timeout)."""
        res = await self._send_once(env, token, topic, push_type, priority, expiration, collapse, body)
        if res.status == 403 and res.reason in TOKEN_REASONS and await self.provider.renew(res.token_at):
            res = await self._send_once(env, token, topic, push_type, priority, expiration, collapse, body)
        return res

    async def _send_once(self, env, token, topic, push_type, priority, expiration, collapse, body):
        try:
            jwt, issued_at = await self.provider.get()
        except ProviderTokenError:
            return ApnsResult(0, "provider_token")
        headers = {"authorization": f"bearer {jwt}", "apns-topic": topic, "apns-push-type": push_type,
                   "apns-priority": str(priority), "apns-expiration": str(int(expiration))}
        if collapse:
            headers["apns-collapse-id"] = collapse
        client = self._clients[env]
        try:
            try:
                r = await client.post(f"/3/device/{token}", headers=headers, content=body)
            except RETRY_ERRORS as e:
                log.info("apns connection dropped (%s): retrying once", type(e).__name__)
                r = await client.post(f"/3/device/{token}", headers=headers, content=body)
        except httpx.TimeoutException:
            return ApnsResult(0, "timeout")
        except httpx.HTTPError as e:
            # Never log the exception text: it holds the URL, so the device token.
            log.warning("apns request failed: %s", type(e).__name__)
            return ApnsResult(0, "network")
        if r.status_code == 200:
            return ApnsResult(200)
        reason, ts = None, None
        try:
            got = r.json()
            reason = got.get("reason") if isinstance(got.get("reason"), str) else None
            if isinstance(got.get("timestamp"), (int, float)):
                ts = got["timestamp"] / 1000.0
        except (ValueError, AttributeError):
            pass
        if reason is not None and not (reason.isascii() and reason.isalpha() and len(reason) <= 64):
            reason = "Unknown"
        retry = r.headers.get("retry-after")
        retry_after = int(retry) if retry and retry.isdigit() else None
        return ApnsResult(r.status_code, reason, ts, retry_after, token_at=issued_at)
