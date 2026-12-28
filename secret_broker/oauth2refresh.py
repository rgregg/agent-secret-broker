"""OAuth 2.0 refresh-token credentials: the broker keeps a short-lived access token fresh by itself.

Some APIs (X, for one) only take user tokens that expire within hours. A credential with an `oauth2` setting
holds the app's client id (and secret), a refresh token and the current access token as keys of ONE structured
field (`asb store --keys`). When an approved request is about to use the credential, the broker checks the
access token it last minted; if it is missing, unknown or near expiry, the broker posts the refresh grant to the
credential's own `token_url` and writes the new access token, and the refresh token if the server rotated it,
back into that same field in one vault write. Agents use `{{ACCESS_VAR}}` as with any token and never see
either value; the refresh needs no approval of its own because it only ever happens inside an approved use.

The setting is operator metadata (the Credentials tab's advanced box; never agent input), validated here when
the catalog loads, so a bad one makes the credential invalid (fails closed):

    "oauth2": {
        "token_url": "https://api.example.com/2/oauth2/token",   https, its host one of allowed_hosts
        "client_id": "MY_CLIENT_ID",                              variable names of this credential
        "client_secret": "MY_CLIENT_SECRET",                      optional with client_auth "body"
        "refresh_token": "MY_REFRESH_TOKEN",
        "access_token": "MY_ACCESS_TOKEN",
        "client_auth": "basic",                                   "basic" (HTTP Basic, default) or "body"
        "scope": "read write",                                    optional: sent with every refresh grant
        "resource": "https://api.example.com/",                   optional (RFC 8707): a URI, or a list of them
        "audience": "https://api.example.com/",                   optional (Auth0 and others)
        "auth_url": "https://example.com/oauth2/authorize"        optional: where "Sign in" sends the human
    }

auth_url is used only by the web sign-in (oauth2login.py): the human's browser goes there, never a secret, so it
need not be on allowed_hosts. Everything else the broker sends goes to token_url.

refresh_token and access_token must be keys of the same item field, so a rotation is all or nothing.
Errors that cross a trust boundary are fixed labels (errclass.OAUTH2); the server's status and its short
`error` code go to the operator log only.
"""
import base64
import hashlib
import ipaddress
import json
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from . import destguard, errclass, masking, structured

OPTIONS = ("token_url", "client_id", "client_secret", "refresh_token", "access_token", "client_auth",
           "scope", "resource", "audience", "auth_url")
EXTRAS = ("scope", "resource", "audience")      # sent with a grant when set
CLIENT_AUTH = ("basic", "body")
EARLY_S = 120               # refresh this long before the server's expiry
DEFAULT_LIFETIME_S = 3600   # a reply without expires_in is trusted for this long
MAX_LIFETIME_S = 86400      # and never longer than this, whatever the server says
MAX_REPLY = 64 * 1024
TIMEOUT_S = 30
_ERROR_CODE = re.compile(r"[a-z_]{1,40}\Z")
_TOKEN = re.compile(r"[\x20-\x7e]+\Z")     # RFC 6749 VSCHAR: printable ASCII, nothing that breaks a field
_SCOPE = re.compile(r"[\x21\x23-\x5b\x5d-\x7e]+( [\x21\x23-\x5b\x5d-\x7e]+)*\Z")   # RFC 6749 3.3
_AUDIENCE = re.compile(r"[\x21-\x7e]{1,256}\Z")
MAX_SCOPE = 1024
MAX_RESOURCES = 5


def internal_vars(sc):
    """The variables of an oauth2 credential that only the broker may use: the client secret and the refresh
    token. They are never filled into an agent's request, never handed to env mode, and a request that names
    one is refused, so no approved call can carry them anywhere (for example to the token endpoint itself,
    whose reply would hold a fresh token pair the masker does not know)."""
    cfg = sc.get("_oauth2")
    if not cfg:
        return frozenset()
    return frozenset(v for v in (cfg["client_secret"], cfg["refresh_token"]) if v)


class RefreshFailed(errclass.ReleaseFailed):
    """The refresh grant failed. `detail` (status and a short error code) is for the operator log only."""

    def __init__(self, detail):
        super().__init__(errclass.OAUTH2)
        self.detail = detail


def parse_cred_config(raw, vars_, hosts):
    """The `oauth2` metadata -> a normalized dict. ValueError with fixed text on anything wrong."""
    if not isinstance(raw, dict):
        raise ValueError("oauth2 must be an object")
    if any(k not in OPTIONS for k in raw):
        raise ValueError("oauth2 has an option that is not known (" + ", ".join(OPTIONS) + ")")
    url = raw.get("token_url")
    try:
        parts = plain_url(url, "oauth2.token_url")
    except ValueError:
        raise ValueError("oauth2.token_url must be a plain https URL (http only for a private IP address)") from None
    if parts.query:
        raise ValueError("oauth2.token_url must be a plain https URL (http only for a private IP address)")
    # the host must be one the credential may already be sent to; the destination guard checks the port on send
    if parts.hostname.lower() not in destguard.host_parts(hosts):
        raise ValueError("oauth2.token_url must be on one of the credential's allowed_hosts")
    auth = raw.get("client_auth", "basic")
    if auth not in CLIENT_AUTH:
        raise ValueError("oauth2.client_auth must be basic or body")
    out = {"token_url": url, "client_auth": auth}
    for role in ("client_id", "client_secret", "refresh_token", "access_token"):
        var = raw.get(role)
        if var is None and role == "client_secret" and auth == "body":
            out[role] = None            # a public client: no secret
            continue
        if not isinstance(var, str) or var not in vars_:
            raise ValueError(f"oauth2.{role} must name one of the credential's variables")
        out[role] = var
    if len({out[r] for r in ("client_id", "refresh_token", "access_token")}) != 3:
        raise ValueError("oauth2.client_id, refresh_token and access_token must be different variables")
    rt, at = vars_[out["refresh_token"]], vars_[out["access_token"]]
    if not rt.get("key") or not at.get("key") or (rt["item"], rt["field"]) != (at["item"], at["field"]):
        raise ValueError("oauth2.refresh_token and access_token must be keys of the same field "
                         "(store the credential with --keys)")
    out.update(parse_extras(raw, "oauth2."))
    if raw.get("auth_url") is not None:
        out["auth_url"] = parse_auth_url(raw["auth_url"], "oauth2.auth_url")
    return out


def parse_extras(raw, label):
    """The optional `scope`, `resource` and `audience` of a setting (or of an agent's sign-in proposal) ->
    {name: value} for the ones set. ValueError with fixed text (never the value) otherwise."""
    out = {}
    scope = raw.get("scope")
    if scope is not None:
        if not isinstance(scope, str) or len(scope) > MAX_SCOPE or not _SCOPE.match(scope):
            raise ValueError(f"{label}scope must be scope names separated by single spaces")
        out["scope"] = scope
    res = raw.get("resource")
    if res is not None:
        many = res if isinstance(res, list) else [res]
        if not 1 <= len(many) <= MAX_RESOURCES or not all(_resource_ok(r) for r in many):
            raise ValueError(f"{label}resource must be an absolute https URI without a fragment, "
                             f"or a list of up to {MAX_RESOURCES}")
        out["resource"] = res
    aud = raw.get("audience")
    if aud is not None:
        if not isinstance(aud, str) or not _AUDIENCE.match(aud):
            raise ValueError(f"{label}audience must be 1 to 256 printable ASCII characters without spaces")
        out["audience"] = aud
    return out


def _resource_ok(uri):
    if not isinstance(uri, str) or len(uri) > 512 or not _TOKEN.match(uri) or " " in uri:
        return False
    parts = urllib.parse.urlsplit(uri)
    return parts.scheme == "https" and bool(parts.hostname) and not parts.fragment


# the only parameters an auth_url query may carry: provider options that change how the sign-in page behaves, never
# where the code goes or what is granted (the broker sets response_type, client_id, redirect_uri, scope, state and
# the PKCE challenge itself; anything else could win at the provider or widen the grant)
AUTH_EXTRA_PARAMS = frozenset({"access_type", "prompt", "login_hint", "domain_hint", "hd", "ui_locales", "display",
                               "max_age", "acr_values"})
_HOSTNAME = re.compile(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_NETLOC = re.compile(r"(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?\Z")


def plain_url(url, label):
    """The checks every OAuth endpoint URL gets (auth_url, token_url) -> its urlsplit parts. https (http only for
    a private LAN address, for a test server), printable ASCII only (no bidi or control character can disguise it
    on the approval page), no credentials or fragment, and an authority a browser and Python read the same way: a
    plain host name or canonical IP literal (not 127.1 or 2130706433) and a port in 1..65535, no backslash
    (browsers take it for "/"). ValueError with fixed text (never the URL) otherwise."""
    bad = ValueError(f"{label} must be a plain https URL (http only for a private IP address)")
    if not isinstance(url, str) or len(url) > 512 or not _TOKEN.match(url) or " " in url or "\\" in url:
        raise bad
    parts = urllib.parse.urlsplit(url)
    try:
        port = parts.port
    except ValueError:
        raise bad from None
    host = parts.hostname or ""
    if (parts.scheme not in ("https", "http") or not host or parts.username is not None
            or parts.password is not None or parts.fragment or not _NETLOC.match(parts.netloc)
            or port == 0 or not (_HOSTNAME.match(host) or _ip(host)) or destguard.legacy_ip_form(host)
            or (parts.scheme == "http" and not _private_ip(host))):
        raise bad
    return parts


def parse_auth_url(url, label="auth_url"):
    """The provider's authorization endpoint: where the human's browser is sent to sign in (checked by plain_url).
    A query may carry only AUTH_EXTRA_PARAMS (each once); the authorization URL is rebuilt from it."""
    parts = plain_url(url, label)
    if ";" in urllib.parse.unquote(parts.query):
        raise ValueError(f"{label} may not have ; in its query")
    names = [k for k, _ in urllib.parse.parse_qsl(parts.query, keep_blank_values=True)]
    if any(n not in AUTH_EXTRA_PARAMS for n in names) or len(names) != len(set(names)):
        raise ValueError(f"{label} may carry only these parameters, once each: "
                         + ", ".join(sorted(AUTH_EXTRA_PARAMS)) + " (the broker sets the rest itself)")
    return url


def _ip(host):
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def grant_form(cfg):
    """The optional parameters every grant to this credential's token endpoint carries (scope, resource,
    audience), as (key, value) pairs; `resource` may repeat (RFC 8707)."""
    pairs = []
    if cfg.get("scope"):
        pairs.append(("scope", cfg["scope"]))
    res = cfg.get("resource")
    for r in (res if isinstance(res, list) else [res] if res else []):
        pairs.append(("resource", r))
    if cfg.get("audience"):
        pairs.append(("audience", cfg["audience"]))
    return pairs


def _private_ip(host):
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    # a LAN address only: never link-local (169.254.169.254 is the cloud metadata service), unspecified (0.0.0.0,
    # ::) or multicast; loopback only for the test suite's local servers
    if ip.is_loopback:
        return destguard.test_loopback_allowed()
    return ip.is_private and not (ip.is_link_local or ip.is_unspecified or ip.is_multicast)


def _digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def _storable(value):
    return (isinstance(value, str) and _TOKEN.match(value) is not None
            and masking.MIN_LEN <= len(value) <= 64 * 1024)


class Refresher:
    """Keeps every oauth2 credential's access token fresh. One lock per credential, so two requests that
    race never spend the same refresh token twice (a rotating server would revoke the pair)."""

    def __init__(self, clock=time.time):
        self._clock = clock
        self._guard = threading.Lock()
        self._locks = {}
        self._minted = {}           # name -> (expires_at, sha256 of the access token the broker minted)
        self._hidden = {}           # name -> broker-only values seen in this run: masked in every response

    def hide(self, name, values):
        """Remember broker-only values (client secret, refresh tokens) so responses mask them although they are
        no longer in the release's env. Bounded: the last few per credential."""
        with self._guard:
            seen = [v for v in self._hidden.get(name, []) if v not in values] + [v for v in values if v]
            self._hidden[name] = seen[-8:]

    def hidden_values(self, names):
        with self._guard:
            return [v for n in names for v in self._hidden.get(n, [])]

    def _lock(self, name):
        with self._guard:
            return self._locks.setdefault(name, threading.Lock())

    def _fresh(self, name, access):
        minted = self._minted.get(name)
        return (minted is not None and minted[1] == _digest(access)
                and minted[0] - EARLY_S > self._clock())

    def ensure(self, name, sc, env, backend, opener, log):
        """Make env's access token valid, refreshing (and storing the result) when needed. Returns True when a
        refresh happened. `opener` is the destination-guarded urllib opener for this credential."""
        cfg = sc["_oauth2"]
        if self._fresh(name, env.get(cfg["access_token"], "")):
            return False
        with self._lock(name):
            ref = sc["vars"][cfg["refresh_token"]]
            aref = sc["vars"][cfg["access_token"]]
            raw = backend.get(ref["item"], ref["field"])            # read again: another thread may have refreshed
            access = structured.get(raw, aref["key"])
            refresh = structured.get(raw, ref["key"])
            if self._fresh(name, access):
                env[cfg["access_token"]] = access
                return False
            new_access, new_refresh, lifetime = self._grant(cfg, env, refresh, opener, log, name)
            try:
                # read again just before the write, so a value saved meanwhile on the Credentials tab survives;
                # if the refresh token itself was replaced meanwhile (a new sign-in), keep the human's one
                current = backend.get(ref["item"], ref["field"])
                superseded = structured.get(current, ref["key"]) != refresh
                updated = None if superseded else structured.set_key(current, aref["key"], new_access)
                if new_refresh is not None and not superseded:
                    updated = structured.set_key(updated, ref["key"], new_refresh)
                if not superseded:
                    backend.put(ref["item"], ref["field"], updated, create=False, keep_previous=True)
            except Exception as e:  # noqa: BLE001 -- the server may already have revoked the old refresh token
                log("oauth2_store_failed", secret=name, error=type(e).__name__, rotated=new_refresh is not None)
                raise RefreshFailed("store") from None
            if new_refresh is not None:
                self.hide(name, [new_refresh])
            if superseded:
                # a new sign-in was saved while this grant was in flight: the tokens just minted belong to the
                # old one, so none of them is stored or used; the next use refreshes from the new sign-in
                log("oauth2_rotation_superseded", secret=name)
                raise RefreshFailed("superseded")
            self._minted[name] = (self._clock() + lifetime, _digest(new_access))
            env[cfg["access_token"]] = new_access
            log("oauth2_refreshed", secret=name, rotated=new_refresh is not None, expires_in=int(lifetime))
            return True

    def _grant(self, cfg, env, refresh, opener, log, name):
        client_id = env[cfg["client_id"]]
        secret = env[cfg["client_secret"]] if cfg["client_secret"] else None
        form = [("grant_type", "refresh_token"), ("refresh_token", refresh)] + grant_form(cfg)
        access, rotated, lifetime = post_grant(cfg["token_url"], cfg["client_auth"], client_id, secret, form,
                                               opener, log, name, "oauth2_refresh_failed")
        return access, (rotated if rotated != refresh else None), lifetime

    def seed(self, name, access, lifetime):
        """A sign-in just stored this access token: it is fresh until the server's expiry."""
        with self._lock(name):
            self._minted[name] = (self._clock() + lifetime, _digest(access))

    def lock(self, name):
        """The per-credential lock, for a sign-in that writes the token field."""
        return self._lock(name)


def post_grant(token_url, client_auth, client_id, secret, form, opener, log, name, event, need_refresh=False):
    """POST one grant to the token endpoint through `opener` (the destination guard) -> (access_token,
    refresh_token or None, lifetime in seconds). RefreshFailed with a fixed label on anything else; the log gets
    the status and the server's short `error` code, never its description or a value."""
    form = list(form)
    headers = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
    if client_auth == "basic":
        pair = f"{urllib.parse.quote(client_id, safe='')}:{urllib.parse.quote(secret or '', safe='')}"
        headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
    else:
        form.append(("client_id", client_id))
        if secret:
            form.append(("client_secret", secret))
    req = urllib.request.Request(token_url, data=urllib.parse.urlencode(form).encode(),
                                 method="POST", headers=headers)
    try:
        with opener.open(req, timeout=TIMEOUT_S) as r:
            status, body = r.status, r.read(MAX_REPLY + 1)
    except urllib.error.HTTPError as e:
        status, body = e.code, e.read(MAX_REPLY + 1)
    except Exception as e:  # noqa: BLE001 -- no text: the label is the whole message
        log(event, secret=name, reason=errclass.classify(e))
        raise RefreshFailed(errclass.classify(e)) from None
    try:
        reply = json.loads(body) if len(body) <= MAX_REPLY else None
    except ValueError:
        reply = None
    if not isinstance(reply, dict):
        reply = {}
    if not 200 <= status < 300:
        code = error_code(reply.get("error"))
        log(event, secret=name, status=status, error=code)
        raise RefreshFailed(f"{status} {code}")
    access, rotated = reply.get("access_token"), reply.get("refresh_token")
    if (not _storable(access) or (rotated is not None and not _storable(rotated))
            or (need_refresh and rotated is None)):
        log(event, secret=name, status=status, error="bad_reply" if rotated is not None or not need_refresh
            else "no_refresh_token")
        raise RefreshFailed("bad reply" if rotated is not None or not need_refresh else "no refresh token")
    lifetime = reply.get("expires_in")
    if not isinstance(lifetime, int) or isinstance(lifetime, bool) or lifetime <= 0:
        lifetime = DEFAULT_LIFETIME_S
    return access, rotated, min(lifetime, MAX_LIFETIME_S)


def error_code(code):
    """A server's `error` value when it is a short code (`invalid_grant`), else "unknown": never free text."""
    return code if isinstance(code, str) and _ERROR_CODE.match(code) else "unknown"
