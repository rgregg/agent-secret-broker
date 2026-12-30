"""The relay's HTTP API (aiohttp). Endpoints, limits and answers: relay/README.md and the plan's section 3.

Nothing here logs or stores a payload, a push secret, an APNs token or an IP address. Errors are fixed labels.
"""

import asyncio
import base64
import binascii
import datetime
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import random
import re
import time

from aiohttp import web

from . import MIN_BROKER_PROTOCOL, PROTOCOL, VERSION, appattest
from .apns import MAX_PAYLOAD, TOKEN_REASONS
from .config import parse_client_ip
from .limits import IpLimiter, client_key, in_networks
from .store import CLOCK_SKEW_S

log = logging.getLogger("asb_relay")

CHALLENGE_TTL = 300
CHALLENGE_LEN = 54                  # base64url of expiry (8) || nonce (16) || HMAC tag (16)
HANDLE_MAX_AGE = 180 * 86400
MAX_HANDLES_PER_KEY = 5
CT_MAX = 3840
COLLAPSE_MAX = 64
EXPIRATION_AHEAD_MAX = 3600
BACKOFF_DEFAULT, BACKOFF_MAX = 30, 300
HANDLE_BACKOFF_DEFAULT = 60
TOKEN_UPDATES_BACKOFF = 60
SWEEP_EVERY = 600
BACKOFF_CACHE_S = 2
# (limit, window seconds)
IP_CHALLENGES = (120, 3600)
IP_ATTESTS = (10, 86400)
IP_APP_CALLS = (120, 3600)          # register, refresh, unregister
IP_NEW_HANDLES = (50, 86400)
KEY_NEW_HANDLES = (5, 86400)
HANDLE_REFRESHES = (10, 86400)
IP_PUSHES = (3000, 3600)
HANDLE_PUSHES = ((60, 600), (1000, 86400))
CLEAN_COST = 0.5
IP_FAILURES = (20, 3600)            # wrong secrets, unknown handles, bad attestations or assertions: then blocked

KINDS = {
    "alert": ("alert", 10, {"aps": {"alert": {"title": "Approval request", "body": "Open ASB Approver to review it"},
                                    "mutable-content": 1, "interruption-level": "time-sensitive",
                                    "thread-id": "asb", "sound": "default", "category": "ASB_ENCRYPTED"}}),
    "clean": ("background", 5, {"aps": {"content-available": 1}}),
}
B64_RE = re.compile(r"[A-Za-z0-9+/]+={0,2}")
B64URL_RE = re.compile(r"[A-Za-z0-9_-]+")
TOKEN_RE = re.compile(r"[0-9a-f]{64,200}")
VERSION_RE = re.compile(r"[0-9A-Za-z.+() -]{1,32}")
COLLAPSE_RE = re.compile(r"[\x21-\x7e]{1,%d}" % COLLAPSE_MAX)
CT_MIN_BYTES = 1 + 32 + 16          # version, enc, AEAD tag
CT_VERSION = 1
APP_BODY_MAX = 4096
ATTEST_BODY_MAX = 32 * 1024
PUSH_BODY_MAX = 6 * 1024


LOG_HANDLE = web.RequestKey("log_handle", str)
LOG_APNS = web.RequestKey("log_apns", str)
RELAY = web.AppKey("relay", object)


class Refused(Exception):
    def __init__(self, status, error, retry_after=None, failure=False, **extra):
        super().__init__(error)
        self.status, self.error, self.retry_after, self.failure, self.extra = status, error, retry_after, failure, extra


def _b64d(s, urlsafe=False):
    if not isinstance(s, str) or not (B64URL_RE if urlsafe else B64_RE).fullmatch(s):
        raise ValueError("b64")
    try:
        if urlsafe:
            return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
        return base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("b64") from None


def _b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def client_data(method, path, challenge, raw):
    """What the app's assertion covers (its clientDataHash is SHA-256 of this): the method and path bind it to one
    endpoint, the challenge makes it fresh, the body is the exact bytes sent."""
    return f"{method} {path}\n{challenge}\n".encode() + raw


def secret_hash(secret):
    return hashlib.sha256(b"asb-relay/push-secret/1|" + secret.encode()).digest()


class Relay:
    def __init__(self, cfg, store, apns, clock=time.time, roots=None):
        self.cfg, self.store, self.apns, self.clock = cfg, store, apns, clock
        self.ips = IpLimiter(clock=clock)
        # The same on every instance (derived from the shared relay secret), so any instance accepts a challenge.
        self._challenge_key = hmac.new(cfg.token_key, b"asb-relay/challenge-key/1", hashlib.sha256).digest()
        self.roots = roots if roots is not None else appattest.load_roots(cfg.attest_roots)
        self._ip_mode = parse_client_ip(cfg.client_ip)
        self._backoff = (0, -1e9)        # (until, when last read from the database)
        self.stopping = False

    # -- helpers ---------------------------------------------------------------------------------------------
    def now(self):
        return int(self.clock())

    def client_ip(self, request):
        kind, arg = self._ip_mode
        if kind == "header":
            values = request.headers.getall(arg, [])
            ip = values[0].strip() if len(values) == 1 else ""     # a repeated header is not trusted
        elif kind == "xff":
            # Every X-Forwarded-For line, in order: a client sending its own extra line must not shift the count.
            joined = ",".join(request.headers.getall("x-forwarded-for", []))
            parts = [p.strip() for p in joined.split(",") if p.strip()]
            ip = parts[-arg] if len(parts) >= arg else ""
        else:
            ip = request.remote or ""
        if client_key(ip) is None:
            return "unknown"
        addr = ipaddress.ip_address(ip)
        return str(addr.ipv4_mapped) if addr.version == 6 and addr.ipv4_mapped else str(addr)

    def ip_limit(self, ip, bucket, limit_window, cost=1.0):
        limit, window = limit_window
        wait = self.ips.hit(bucket, ip, limit, window, cost)
        if wait:
            raise Refused(429, "rate_limited", retry_after=wait)

    def check_ip(self, ip):
        if in_networks(ip, self.cfg.blocked_networks):
            raise Refused(403, "blocked")
        wait = self.ips.over("fail", ip, *IP_FAILURES)
        if wait:
            raise Refused(429, "ip_blocked", retry_after=wait)

    async def db_limit(self, bucket, limit_window, cost=1.0):
        limit, window = limit_window
        count, left = await self.store.hit(bucket, window, cost)
        if count > limit:
            raise Refused(429, "rate_limited", retry_after=max(1, left))

    async def read_json(self, request, max_size):
        if (request.content_length or 0) > max_size:
            raise Refused(413, "too_large")
        buf = bytearray()
        while True:     # read() returns what is buffered, so loop to the end (or past the limit)
            chunk = await request.content.read(max_size + 1 - len(buf))
            if not chunk:
                break
            buf += chunk
            if len(buf) > max_size:
                raise Refused(413, "too_large")
        raw = bytes(buf)
        try:
            body = json.loads(raw)
        except (ValueError, UnicodeDecodeError):
            raise Refused(400, "bad_request") from None
        if not isinstance(body, dict):
            raise Refused(400, "bad_request")
        return raw, body

    # -- App Attest ------------------------------------------------------------------------------------------
    async def challenge(self, request):
        ip = self.client_ip(request)
        self.check_ip(ip)
        self.ip_limit(ip, "challenge", IP_CHALLENGES)
        # Stateless: nothing is written until it is used, so this unauthenticated endpoint costs no database row.
        exp = (self.now() + CHALLENGE_TTL).to_bytes(8, "big")
        nonce = os.urandom(16)
        c = _b64url(exp + nonce + self._challenge_tag(exp + nonce))
        return web.json_response({"challenge": c, "expires_in": CHALLENGE_TTL})

    def _challenge_tag(self, data):
        return hmac.new(self._challenge_key, data, hashlib.sha256).digest()[:16]

    async def _take_challenge(self, c):
        """A challenge this relay (any instance) signed, not expired, and used for the first time."""
        raw = None
        if isinstance(c, str) and len(c) == CHALLENGE_LEN and B64URL_RE.fullmatch(c):
            try:
                raw = _b64d(c, urlsafe=True)
            except ValueError:
                raw = None
        # Only the canonical spelling: the last base64url character carries 2 unused bits, so one challenge has
        # several spellings that decode alike, and each would otherwise be a fresh key for spend_challenge.
        if raw is None or len(raw) != 40 or _b64url(raw) != c \
                or not hmac.compare_digest(raw[24:], self._challenge_tag(raw[:24])):
            raise Refused(401, "challenge_invalid", failure=True)
        exp = int.from_bytes(raw[:8], "big")
        now = self.now()
        # Expired, or minted by a clock further ahead than CLOCK_SKEW_S: the sweep keeps spent challenges only
        # SPENT_CHALLENGE_GRACE past expiry, which covers the skew allowed here and no more.
        if exp < now or exp > now + CHALLENGE_TTL + CLOCK_SKEW_S \
                or not await self.store.spend_challenge(c, exp):
            raise Refused(401, "challenge_invalid", failure=True)

    async def attest(self, request):
        ip = self.client_ip(request)
        self.check_ip(ip)
        self.ip_limit(ip, "attest", IP_ATTESTS)
        _raw, body = await self.read_json(request, ATTEST_BODY_MAX)
        try:
            key_id = _b64d(body.get("key_id"))
            attestation = _b64d(body.get("attestation"))
        except ValueError:
            raise Refused(400, "bad_request") from None
        if len(key_id) != 32:
            raise Refused(400, "bad_request")
        challenge = body.get("challenge")
        await self._take_challenge(challenge)
        now = datetime.datetime.fromtimestamp(self.clock(), datetime.timezone.utc)
        try:
            key = appattest.verify_attestation(attestation, hashlib.sha256(challenge.encode()).digest(), key_id,
                                               self.cfg.app_ids, self.roots, now)
        except appattest.AttestError as e:
            log.info("attestation refused: %s", e.reason)
            raise Refused(401, "attestation_invalid", failure=True) from None
        if appattest.APNS_ENV[key.environment] not in self.cfg.environments:
            raise Refused(403, "environment_not_served")
        kid = base64.b64encode(key_id).decode()
        if await self.store.is_blocked(key=kid):
            raise Refused(403, "blocked")
        if not await self.store.add_key(kid, key.public_key, key.app_id, key.environment):
            raise Refused(409, "key_exists")
        return web.json_response({"status": "attested", "environment": key.environment}, status=201)

    async def asserted(self, request, fields):
        """For register, refresh and unregister: check the App Attest assertion over client_data(method, path,
        challenge, body), so an assertion made for one endpoint is refused by every other, and refuse any body
        field outside `fields`. Returns (stored key, parsed body)."""
        ip = self.client_ip(request)
        self.check_ip(ip)
        self.ip_limit(ip, "app", IP_APP_CALLS)
        raw, body = await self.read_json(request, APP_BODY_MAX)
        if not set(body) <= set(fields):
            raise Refused(400, "bad_request")
        try:
            key_id = _b64d(request.headers.get("x-asb-key-id", ""))
            assertion = _b64d(request.headers.get("x-asb-assertion", ""))
        except ValueError:
            raise Refused(400, "bad_request") from None
        challenge = request.headers.get("x-asb-challenge", "")
        await self._take_challenge(challenge)
        kid = base64.b64encode(key_id).decode()
        key = await self.store.get_key(kid)
        if key is None:
            raise Refused(401, "unknown_key", failure=True)
        try:
            counter = appattest.verify_assertion(assertion, client_data(request.method, request.path, challenge, raw),
                                                 key["public_key"], key["app_id"], key["counter"])
        except appattest.AttestError as e:
            log.info("assertion refused: %s", e.reason)
            raise Refused(401, "assertion_invalid", failure=True) from None
        if not await self.store.advance_counter(kid, counter):
            raise Refused(401, "assertion_invalid", failure=True)
        if await self.store.is_blocked(key=kid):
            raise Refused(403, "blocked")
        key["ip"] = ip
        return key, body

    def _app_version(self, body):
        v = body.get("app_version")
        if not isinstance(v, str) or not VERSION_RE.fullmatch(v):
            raise Refused(400, "bad_request")
        return v

    def _token(self, body, key):
        token, env = body.get("apns_token"), body.get("environment")
        if not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
            raise Refused(400, "bad_request")
        # A development build's key only registers sandbox tokens, a production build's only production ones.
        if env != appattest.APNS_ENV[key["environment"]]:
            raise Refused(400, "environment_mismatch")
        if env not in self.cfg.environments:
            raise Refused(403, "environment_not_served")
        return token, env

    async def register(self, request):
        key, body = await self.asserted(request, ("apns_token", "environment", "app_version"))
        token, env = self._token(body, key)
        version = self._app_version(body)
        if await self.store.is_blocked(app_version=version):
            raise Refused(403, "app_version_blocked")
        self.ip_limit(key["ip"], "new_handle", IP_NEW_HANDLES)
        await self.db_limit(f"kh:{key['key_id']}", KEY_NEW_HANDLES)
        handle, secret = _b64url(os.urandom(16)), _b64url(os.urandom(32))
        topic = key["app_id"].split(".", 1)[1]
        await self.store.add_handle(handle, key["key_id"], token, env, topic, secret_hash(secret), version)
        # Over the cap, the oldest go (their brokers get "handle gone").
        await self.store.trim_handles(key["key_id"], handle, MAX_HANDLES_PER_KEY - 1)
        request[LOG_HANDLE] = handle
        return web.json_response({"handle": handle, "push_secret": secret}, status=201)

    def _handle_of(self, body):
        h = body.get("handle")
        if not isinstance(h, str) or len(h) != 22 or not B64URL_RE.fullmatch(h):
            raise Refused(400, "bad_request")
        return h

    async def refresh(self, request):
        key, body = await self.asserted(request, ("handle", "apns_token", "environment", "app_version"))
        handle = self._handle_of(body)
        token, _env = self._token(body, key)
        version = self._app_version(body)
        if await self.store.is_blocked(app_version=version):
            raise Refused(403, "app_version_blocked")
        request[LOG_HANDLE] = handle
        # Ownership first: another install must not use up this handle's refreshes, nor learn whether it is
        # blocked.
        h = await self.store.get_handle(handle)
        if h is None or h["key_id"] != key["key_id"]:
            raise Refused(410, "handle_gone")
        if await self.store.is_blocked(handle=handle):
            raise Refused(403, "blocked")
        await self.db_limit(f"hr:{handle}", HANDLE_REFRESHES)
        if not await self.store.refresh_handle(handle, key["key_id"], token, version):
            raise Refused(410, "handle_gone")
        return web.json_response({"status": "refreshed"})

    async def unregister(self, request):
        key, body = await self.asserted(request, ("handle",))
        handle = self._handle_of(body)
        request[LOG_HANDLE] = handle
        if not await self.store.delete_handle(handle, key["key_id"]):
            raise Refused(410, "handle_gone")
        return web.json_response({"status": "unregistered"})

    # -- push ------------------------------------------------------------------------------------------------
    def _push_body(self, body):
        handle = self._handle_of(body)
        kind, ct, collapse, exp = body.get("kind"), body.get("ct"), body.get("collapse"), body.get("expires_at")
        if kind not in KINDS:
            raise Refused(400, "bad_kind")
        if not isinstance(ct, str):
            raise Refused(400, "bad_request")
        if len(ct) > CT_MAX:
            raise Refused(413, "too_large")
        try:
            raw = _b64d(ct)
        except ValueError:
            raise Refused(400, "bad_request") from None
        if len(raw) < CT_MIN_BYTES or raw[0] != CT_VERSION:
            raise Refused(400, "bad_ciphertext")
        if collapse is not None and (not isinstance(collapse, str) or not COLLAPSE_RE.fullmatch(collapse)):
            raise Refused(400, "bad_collapse")
        if not isinstance(exp, int) or isinstance(exp, bool) or exp < 0:
            raise Refused(400, "bad_request")
        now = self.now()
        if exp and exp <= now:
            raise Refused(400, "expired")
        return handle, kind, ct, collapse, 0 if exp == 0 else min(exp, now + EXPIRATION_AHEAD_MAX)

    async def _global_backoff(self):
        until, read_at = self._backoff
        now = self.clock()
        if now - read_at >= BACKOFF_CACHE_S:
            until = await self.store.get_state("apns_backoff_until")
            self._backoff = (until, now)
        return max(0, int(until - now))

    async def _set_global_backoff(self, seconds):
        until = self.now() + seconds
        await self.store.raise_state("apns_backoff_until", until)
        self._backoff = (max(until, self._backoff[0]), self.clock())

    async def push(self, request):
        ip = self.client_ip(request)
        self.check_ip(ip)
        self.ip_limit(ip, "push", IP_PUSHES)
        proto = request.headers.get("x-asb-relay-protocol")
        if proto is not None and (not proto.isdigit() or int(proto) < MIN_BROKER_PROTOCOL):
            raise Refused(400, "protocol_unsupported")
        auth = request.headers.get("authorization", "")
        if not auth.startswith("Bearer ") or not 20 <= len(auth) <= 200:
            raise Refused(401, "unauthorized", failure=True)
        _raw, body = await self.read_json(request, PUSH_BODY_MAX)
        handle, kind, ct, collapse, expiration = self._push_body(body)
        request[LOG_HANDLE] = handle
        h = await self.store.get_handle(handle)
        if h is None:
            raise Refused(410, "handle_gone", failure=True)
        if not hmac.compare_digest(h["secret_hash"], secret_hash(auth[len("Bearer "):])):
            raise Refused(403, "forbidden", failure=True)
        if self.now() - h["refreshed"] > HANDLE_MAX_AGE:
            await self.store.delete_handle(handle)
            raise Refused(410, "handle_gone")
        if await self.store.is_blocked(handle=handle, key=h["key_id"], app_version=h["app_version"]):
            # Not 410: a block can be lifted (an app update, an unblock), and 410 makes the broker drop the device.
            raise Refused(403, "blocked")
        wait = await self._global_backoff()
        if wait:
            raise Refused(503, "apns_unavailable", retry_after=wait)
        if h["backoff_until"] > self.now():
            raise Refused(429, "rate_limited", retry_after=h["backoff_until"] - self.now())
        cost = CLEAN_COST if kind == "clean" else 1.0
        for lw in HANDLE_PUSHES:
            await self.db_limit(f"hp{lw[1]}:{handle}", lw, cost)
        push_type, priority, envelope = KINDS[kind]
        payload = json.dumps({**envelope, "e": ct}, separators=(",", ":")).encode()
        if len(payload) > MAX_PAYLOAD:
            raise Refused(413, "too_large")
        res = await self.apns.send(h["apns_env"], h["apns_token"], h["topic"], push_type, priority, expiration,
                                   collapse, payload)
        request[LOG_APNS] = f"{res.status}:{res.reason or ''}"
        return await self._answer(h, res)

    async def _answer(self, h, res):
        handle = h["handle"]
        if res.status == 200:
            await self.store.count_push(handle)
            return web.json_response({"status": "sent"})
        if res.status == 410:
            if await self.store.delete_if_stale(handle, h["apns_token"],
                                                res.timestamp if res.timestamp else self.now()):
                raise Refused(410, "handle_gone")
            raise Refused(503, "retry", retry_after=1)       # the token changed meanwhile: try again
        if res.status == 413:
            raise Refused(413, "too_large")
        if res.status == 429 and res.reason == "TooManyProviderTokenUpdates":
            # Our key, not this device: everyone waits, and someone should look.
            wait = min(res.retry_after or TOKEN_UPDATES_BACKOFF, BACKOFF_MAX)
            await self._set_global_backoff(wait)
            log.error("apns: TooManyProviderTokenUpdates, backing off %ds", wait)
            raise Refused(503, "apns_unavailable", retry_after=wait)
        if res.status == 429:
            wait = min(res.retry_after or HANDLE_BACKOFF_DEFAULT, BACKOFF_MAX)
            await self.store.set_handle_backoff(handle, self.now() + wait)
            raise Refused(429, "rate_limited", retry_after=wait)
        if res.status in (500, 503):
            wait = min(res.retry_after or BACKOFF_DEFAULT, BACKOFF_MAX)
            await self._set_global_backoff(wait)
            log.warning("apns overloaded: backing off %ds", wait)
            raise Refused(503, "apns_unavailable", retry_after=wait)
        if res.status == 0:
            raise Refused(503, "apns_unavailable", retry_after=5)
        if res.status == 403 and res.reason in TOKEN_REASONS:
            log.error("apns refused the provider token")
            raise Refused(503, "apns_unavailable", retry_after=60)
        # BadDeviceToken, DeviceTokenNotForTopic and the like: keep the handle (a config mistake must not wipe every
        # registration, as in the broker's apns transport) and say so.
        raise Refused(502, "apns_rejected", reason=res.reason or "Unknown")

    # -- health ----------------------------------------------------------------------------------------------
    async def health(self, request):
        return web.json_response({"status": "stopping" if self.stopping else "ok", "version": VERSION,
                                  "protocol": PROTOCOL, "min_broker_protocol": MIN_BROKER_PROTOCOL,
                                  "git_sha": self.cfg.git_sha},
                                 status=503 if self.stopping else 200)

    # -- housekeeping ----------------------------------------------------------------------------------------
    async def sweeper(self):
        while True:
            await asyncio.sleep(SWEEP_EVERY * random.uniform(0.8, 1.2))
            try:
                n = await self.store.sweep(HANDLE_MAX_AGE)
                self.ips.sweep()
                if n:
                    log.info("swept %d stale handles", n)
            except Exception as e:  # noqa: BLE001 -- keep sweeping; the next run retries
                log.warning("sweep failed: %s", type(e).__name__)


def _route_name(request):
    info = request.match_info
    route = getattr(info, "route", None)
    resource = getattr(route, "resource", None)
    return resource.canonical if resource is not None else "unmatched"


@web.middleware
async def middleware(request, handler):
    start = time.monotonic()
    status = 500
    try:
        try:
            resp = await handler(request)
        except Refused as r:
            headers = {"retry-after": str(int(r.retry_after))} if r.retry_after else None
            resp = web.json_response({"error": r.error, **r.extra}, status=r.status, headers=headers)
            relay = request.app.get(RELAY)
            if r.failure and relay is not None:
                relay.ips.hit("fail", relay.client_ip(request), *IP_FAILURES)
        except web.HTTPException as e:
            resp = web.json_response({"error": "not_found" if e.status == 404 else "bad_request"}, status=e.status)
        except Exception as e:  # noqa: BLE001 -- never echo exception text
            log.error("unhandled %s in %s", type(e).__name__, _route_name(request))
            resp = web.json_response({"error": "internal"}, status=500)
        status = resp.status
        resp.headers["cache-control"] = "no-store"
        return resp
    finally:
        entry = {"event": "request", "method": request.method, "route": _route_name(request), "status": status,
                 "ms": round((time.monotonic() - start) * 1000)}
        if request.get(LOG_HANDLE):
            entry["handle"] = request[LOG_HANDLE]
        if request.get(LOG_APNS):
            entry["apns"] = request[LOG_APNS]
        logging.getLogger("asb_relay.access").info(json.dumps(entry, separators=(",", ":")))


def make_app(relay):
    app = web.Application(middlewares=[middleware], client_max_size=ATTEST_BODY_MAX)
    app[RELAY] = relay
    app.router.add_get("/v1/health", relay.health)
    app.router.add_get("/v1/challenge", relay.challenge)
    app.router.add_post("/v1/attest", relay.attest)
    app.router.add_post("/v1/register", relay.register)
    app.router.add_post("/v1/refresh", relay.refresh)
    app.router.add_post("/v1/unregister", relay.unregister)
    app.router.add_post("/v1/push", relay.push)
    return app
