"""Configuration, from the environment only (so one image runs on Cloud Run, Cloudflare Containers or compose).

Every secret can be given as `NAME` (the value) or `NAME_FILE` (a path to it, e.g. a mounted secret). Nothing here
is logged except the names of what is missing.
"""

import base64
import ipaddress
import os
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

APPLE_HOSTS = {"production": "https://api.push.apple.com", "sandbox": "https://api.sandbox.push.apple.com"}
APP_ID_RE = re.compile(r"[A-Z0-9]{10}\.[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+")
TEAM_RE = re.compile(r"[A-Z0-9]{10}")
HEADER_RE = re.compile(r"[A-Za-z0-9-]{1,64}")
HERE = os.path.dirname(os.path.abspath(__file__))
APPLE_ROOT = os.path.join(HERE, "apple_app_attestation_root_ca.pem")


class ConfigError(ValueError):
    pass


def _secret(env, name, required=True):
    if env.get(name):
        return env[name]
    path = env.get(name + "_FILE")
    if path:
        try:
            with open(path, encoding="utf-8") as f:
                return f.read()
        except OSError as e:
            raise ConfigError(f"{name}_FILE cannot be read ({type(e).__name__})") from None
    if required:
        raise ConfigError(f"{name} or {name}_FILE is required")
    return None


def database_url(env):
    """RELAY_DATABASE_URL or RELAY_DATABASE_URL_FILE (a Postgres URL carries its password, so it can be a secret)."""
    db = (_secret(env, "RELAY_DATABASE_URL", required=False) or "").strip()
    if not db.startswith(("postgres://", "postgresql://", "sqlite:///")):
        raise ConfigError("RELAY_DATABASE_URL must be postgres://... or sqlite:///path")
    return db


def _token_key(raw):
    try:
        key = base64.b64decode(raw.strip(), validate=True)
    except ValueError:
        key = b""
    if len(key) != 32:
        raise ConfigError("RELAY_TOKEN_KEY must be 32 bytes, base64 (python -m asb_relay.admin gen-token-key)")
    return key


@dataclass
class Config:
    database_url: str
    app_ids: list
    team_id: str
    key_id: str
    apns_key_pem: str
    token_key: bytes
    host: str = "0.0.0.0"
    port: int = 8080
    apns_urls: dict = field(default_factory=lambda: dict(APPLE_HOSTS))
    apns_ca_file: str = None          # only to trust a fake APNs in development
    environments: tuple = ("production", "sandbox")
    client_ip: str = "peer"           # peer | header:<name> | xff:<n>
    blocked_networks: list = field(default_factory=list)
    attest_roots: list = field(default_factory=lambda: [APPLE_ROOT])
    dev_mode: bool = False
    git_sha: str = "unknown"          # RELAY_GIT_SHA, baked into the image at build time
    log_level: str = "info"
    shutdown_timeout: float = 8.0     # Cloud Run gives 10 s after SIGTERM

    @classmethod
    def from_env(cls, env=None):
        env = os.environ if env is None else env
        db = database_url(env)
        app_ids = [a.strip() for a in env.get("RELAY_APP_IDS", "").split(",") if a.strip()]
        if not app_ids or not all(APP_ID_RE.fullmatch(a) for a in app_ids):
            raise ConfigError("RELAY_APP_IDS must list TEAMID.bundle.id values, comma separated")
        team, kid = env.get("RELAY_APNS_TEAM_ID", ""), env.get("RELAY_APNS_KEY_ID", "")
        if not TEAM_RE.fullmatch(team) or not TEAM_RE.fullmatch(kid):
            raise ConfigError("RELAY_APNS_TEAM_ID and RELAY_APNS_KEY_ID must be 10 characters, A-Z and 0-9")
        cfg = cls(database_url=db, app_ids=app_ids, team_id=team, key_id=kid,
                  apns_key_pem=_secret(env, "RELAY_APNS_KEY"), token_key=_token_key(_secret(env, "RELAY_TOKEN_KEY")))
        cfg.host = env.get("RELAY_HOST", "0.0.0.0")
        try:
            cfg.port = int(env.get("PORT", "8080"))
        except ValueError:
            raise ConfigError("PORT must be a number") from None
        overridden = False
        for envname in APPLE_HOSTS:
            url = env.get(f"RELAY_APNS_{envname.upper()}_URL")
            if url:
                parts = urlparse(url)
                if parts.scheme != "https" or not parts.hostname or parts.path.strip("/") or parts.query:
                    raise ConfigError(f"RELAY_APNS_{envname.upper()}_URL must be https://host[:port]")
                cfg.apns_urls[envname] = url.rstrip("/")
                overridden = True
        cfg.apns_ca_file = env.get("RELAY_APNS_CA_FILE") or None
        envs = tuple(e.strip() for e in env.get("RELAY_ENVIRONMENTS", "production,sandbox").split(",") if e.strip())
        if not envs or any(e not in APPLE_HOSTS for e in envs):
            raise ConfigError("RELAY_ENVIRONMENTS must be production and/or sandbox")
        cfg.environments = envs
        cfg.client_ip = env.get("RELAY_CLIENT_IP", "peer")
        parse_client_ip(cfg.client_ip)
        try:
            cfg.blocked_networks = [ipaddress.ip_network(n.strip(), strict=False)
                                    for n in env.get("RELAY_BLOCKED_IPS", "").split(",") if n.strip()]
        except ValueError:
            raise ConfigError("RELAY_BLOCKED_IPS must be IP addresses or CIDR networks") from None
        cfg.log_level = env.get("RELAY_LOG_LEVEL", "info").lower()
        cfg.dev_mode = env.get("RELAY_DEV_MODE") == "1"
        cfg.git_sha = env.get("RELAY_GIT_SHA") or "unknown"
        dev_root = env.get("RELAY_DEV_APPATTEST_ROOT_FILE")
        if (dev_root or cfg.apns_ca_file or overridden) and not cfg.dev_mode:
            # A test root, a private CA or another APNs host exists only for a local stack with a fake APNs.
            raise ConfigError("RELAY_DEV_APPATTEST_ROOT_FILE, RELAY_APNS_CA_FILE and RELAY_APNS_*_URL "
                              "need RELAY_DEV_MODE=1")
        if cfg.dev_mode:
            # Never let dev mode reach a relay that talks to Apple: a trusted test root would let anyone register.
            # Compare hostnames, so case, a port or a trailing dot cannot slip an Apple host past the check.
            apple = {urlparse(u).hostname for u in APPLE_HOSTS.values()}
            if any((urlparse(u).hostname or "").rstrip(".").lower() in apple for u in cfg.apns_urls.values()):
                raise ConfigError("RELAY_DEV_MODE needs fake APNs URLs (RELAY_APNS_PRODUCTION_URL, _SANDBOX_URL)")
        if dev_root:
            cfg.attest_roots = [dev_root]
        return cfg


def parse_client_ip(spec):
    """'peer', 'header:<name>' (a header the platform in front sets and the client cannot), or 'xff:<n>' (the n-th
    address from the right of X-Forwarded-For). Returns (kind, arg)."""
    if spec == "peer":
        return "peer", None
    kind, _, arg = spec.partition(":")
    if kind == "header" and HEADER_RE.fullmatch(arg):
        return "header", arg
    if kind == "xff" and arg.isdigit() and 1 <= int(arg) <= 5:
        return "xff", int(arg)
    raise ConfigError("RELAY_CLIENT_IP must be peer, header:<name> or xff:<1-5>")
