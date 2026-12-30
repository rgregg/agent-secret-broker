"""`python -m secret_broker.quickstart`: first-run setup and start for the self-hosted quick start.

The quick start (deploy/quickstart/compose.yaml, docs/quickstart.md) runs the broker with the encrypted local store
behind a bundled Caddy that terminates TLS and signs the approver in with a generated password. Nothing to edit:

    setup            make the store, its key, the approver's login and the proxy secret (once; safe to re-run)
    start            build the config from what setup made plus a few environment variables, then run the broker
    reset-password   a new approver password (restart the proxy afterwards)
    config           print the config `start` would use (it holds file paths, never a secret)

Layout (two volumes):

    /data            the broker's state, the one volume to back up: store.enc, store_key, audit log, clients,
                     web push keys, and an optional config.json with your own overrides
    /proxy/auth      shared with Caddy: admin.user, admin.hash (argon2id, never the password), proxy_secret,
                     tls.caddy (its TLS choice); Caddy keeps its certificates in /proxy/caddy

Environment (all optional): ASB_HOST (the name or address you open in a browser, default localhost),
ASB_HTTPS_PORT (default 443) and ASB_API_PORT (default 8443), the host ports the proxy publishes; ASB_ADMIN_USER
(default admin, read by setup only); ASB_RELAY_URL (reserved for the push relay, see `_notify`). BROKER_CONFIG, if
set, is merged last and wins, as for `python -m secret_broker`.

Secrets this prints (the password, the recovery key) go to the terminal of `docker compose run --rm broker setup`
only, never to the running container's log.
"""
import argparse
import base64
import json
import os
import re
import secrets
import sys


NOT_SET_UP = 78         # EX_CONFIG: `start` before `setup`
_HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$")
_USER_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
# argon2id, Caddy's own `hash-password --algorithm argon2id` defaults (time 1, 46 MiB, 1 thread, 32 bytes)
_ARGON = {"iterations": 1, "memory_cost": 47104, "lanes": 1, "length": 32}


class SetupError(Exception):
    pass


def paths():
    data = os.environ.get("ASB_DATA_DIR") or "/data"
    proxy = os.environ.get("ASB_PROXY_DIR") or "/proxy"
    auth = os.path.join(proxy, "auth")
    return {
        "data": data,
        "proxy": proxy,
        "store": os.path.join(data, "store.enc"),
        "key": os.path.join(data, "store_key"),
        "overrides": os.path.join(data, "config.json"),
        "audit": os.path.join(data, "audit.jsonl"),
        "auth": auth,
        "user": os.path.join(auth, "admin.user"),
        "hash": os.path.join(auth, "admin.hash"),
        "proxy_secret": os.path.join(auth, "proxy_secret"),
        "tls": os.path.join(auth, "tls.caddy"),
    }


# -- environment ----------------------------------------------------------------------------------------------
def _port(name, default):
    raw = os.environ.get(name, "").strip() or str(default)
    if not raw.isdigit() or not 0 < int(raw) < 65536:
        raise SetupError(f"{name} must be a port number (1-65535), not {raw!r}")
    return int(raw)


def host():
    h = os.environ.get("ASB_HOST", "").strip() or "localhost"
    if not _HOST_RE.match(h):
        raise SetupError(f"ASB_HOST must be a host name or IPv4 address (no scheme, port or path), not {h!r}")
    return h.lower()


def _url(port):
    return f"https://{host()}" + ("" if port == 443 else f":{port}")


# .ts.net: Tailscale MagicDNS names resolve only inside the tailnet, so no public ACME check can reach them
_LOCAL_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa", ".lan", ".home", ".test", ".ts.net")


def internal_ca():
    """Does Caddy sign ASB_HOST with its own CA (`tls internal`) instead of getting a public certificate?
    ASB_TLS=internal or ASB_TLS=public decides; otherwise internal for localhost, an IP address, a name without
    a dot and the usual private suffixes, which no public CA will sign. Browsers and asb do not trust Caddy's own
    CA out of the box (docs/quickstart.md, "HTTPS")."""
    mode = os.environ.get("ASB_TLS", "").strip().lower()
    if mode in ("internal", "public"):
        return mode == "internal"
    if mode:
        raise SetupError(f"ASB_TLS must be internal or public, not {mode!r}")
    h = host()
    return (h == "localhost" or re.fullmatch(r"[0-9.]+", h) is not None or "." not in h
            or h.endswith(_LOCAL_SUFFIXES))


def proxy_ip():
    """The bundled proxy's fixed address on the quick start's own network (ASB_PROXY_IP, set by compose.yaml), or
    None outside the quick start's compose file. The broker trusts X-Forwarded-For from it only, so per-source limits
    (enrollment) and the audit log see each real client instead of one proxy address."""
    raw = os.environ.get("ASB_PROXY_IP", "").strip()
    if not raw:
        return None
    import ipaddress
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        raise SetupError(f"ASB_PROXY_IP must be an IP address, not {raw!r}") from None
    if ip.version != 4:     # the quick start's network is IPv4; "/32" on an IPv6 address would trust a huge range
        raise SetupError(f"ASB_PROXY_IP must be an IPv4 address (the quick start's network is IPv4), not {raw!r}")
    if ip.is_loopback or ip.is_unspecified:
        raise SetupError("ASB_PROXY_IP must be the proxy container's address on the compose network")
    return str(ip)


def approve_url():
    return _url(_port("ASB_HTTPS_PORT", 443))


def api_url():
    return _url(_port("ASB_API_PORT", 8443))


# -- files ----------------------------------------------------------------------------------------------------
def _write_new(path, text, mode=0o600):
    """Create `path` with `text` (no trailing newline: Caddy's {file.*} reads it as is), never overwriting."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "w") as f:
        f.write(text)


def _replace(path, text, mode=0o600):
    tmp = path + ".tmp"
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    _write_new(tmp, text, mode)
    os.replace(tmp, path)


def _read(path):
    with open(path) as f:
        return f.read().strip()


def _ensure_dir(path, mode):
    os.makedirs(path, mode=mode, exist_ok=True)
    if not os.access(path, os.W_OK):
        raise SetupError(f"{path} is not writable by uid {os.getuid()}: the volume must be owned by 65534 "
                         f"(chown -R 65534:65534 on the host directory, or use a named volume)")


def hash_password(password):
    """A PHC argon2id string Caddy's `basic_auth argon2id` accepts."""
    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
    return Argon2id(salt=os.urandom(16), **_ARGON).derive_phc_encoded(password.encode())


def new_password():
    # 20 characters from an unambiguous alphabet (~99 bits), in groups of five for typing
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    s = "".join(secrets.choice(alphabet) for _ in range(20))
    return "-".join(s[i:i + 5] for i in range(0, 20, 5))


def _ensure_dirs(p):
    _ensure_dir(p["proxy"], 0o755)
    _ensure_dir(p["auth"], 0o700)


def ensure_proxy_files(p):
    """What Caddy reads besides the login: the token it adds as X-ASB-Proxy-Secret (machine to machine, made
    silently whenever it is missing) and its TLS choice for ASB_HOST (rewritten on every start, so changing
    ASB_HOST or ASB_TLS needs only a restart of both containers)."""
    _ensure_dirs(p)
    if not os.path.exists(p["proxy_secret"]):
        _write_new(p["proxy_secret"], secrets.token_hex(32))
    _replace(p["tls"], "tls internal\n" if internal_ca() else "# a public certificate (ACME)\n")


def set_password(p, user):
    password = new_password()
    _replace(p["user"], user)
    _replace(p["hash"], hash_password(password))
    return password


def is_set_up(p=None):
    p = p or paths()
    return os.path.exists(p["store"]) and os.path.exists(p["key"])


# -- commands -------------------------------------------------------------------------------------------------
def cmd_setup(args, out=print):
    from .localstore import Key, create_store
    p = paths()
    _ensure_dir(p["data"], 0o700)
    user = (os.environ.get("ASB_ADMIN_USER", "").strip() or "admin")
    if not _USER_RE.match(user):
        raise SetupError("ASB_ADMIN_USER may use letters, digits, '.', '_' and '-' (at most 64)")
    approve, api = approve_url(), api_url()
    internal_ca()                   # a bad ASB_TLS fails here, before anything is made
    _ensure_dirs(p)                 # and an unwritable /proxy too: the recovery key below is shown only once
    if is_set_up(p):
        ensure_proxy_files(p)
        out("Already set up: nothing was changed.")
        if not os.path.exists(p["hash"]):
            out("The proxy volume has no approver login (it was recreated?). Make a new one with:")
            out("    docker compose run --rm broker reset-password && docker compose restart")
        out(f"Approval site: {approve}")
        return 0
    if os.path.exists(p["store"]) or os.path.exists(p["key"]):
        raise SetupError(f"found only one of {p['store']} and {p['key']}: restore the missing one from your "
                         "backup (setup will not replace a store it cannot open)")
    raw_key = base64.b64encode(os.urandom(32)).decode("ascii")
    recovery = base64.b64encode(os.urandom(32)).decode("ascii")
    _write_new(p["key"], raw_key + "\n")
    create_store(p["store"], Key(raw_key), recovery_key=Key(recovery))
    os.chmod(p["store"], 0o600)
    ensure_proxy_files(p)
    password = set_password(p, user)
    out(f"""
Agent Secret Broker is set up. This is shown ONCE, here only (not in the container log).

  Approval site   {approve}
  User            {user}
  Password        {password}

  Store recovery key (opens the credential store if /data/store_key is ever lost; keep it offline,
  for example in your password manager):
      {recovery}

Next:
  1. docker compose up -d
  2. Open {approve} and sign in.{' Your browser will warn about the certificate: see "HTTPS" in the quick start.' if internal_ca() else ''}
  3. On each machine where an agent runs, install asb and enroll it (you approve it on the approval site):
         asb enroll --name "$(hostname)" --url {api}
     On this Docker host itself you can also use --url http://127.0.0.1:8800.
  4. Add credentials on the approval site (Credentials), or with `asb store`.
""".rstrip() + "\n")
    return 0


def cmd_reset_password(args, out=print):
    p = paths()
    if not is_set_up(p):
        raise SetupError("not set up yet: run `docker compose run --rm broker setup` first")
    made_secret = not os.path.exists(p["proxy_secret"])
    ensure_proxy_files(p)
    user = _read(p["user"]) if os.path.exists(p["user"]) else (os.environ.get("ASB_ADMIN_USER", "").strip()
                                                                or "admin")
    password = set_password(p, user)
    out(f"New approver password for {user}: {password}")
    if made_secret:     # the proxy volume was new: the running broker still holds the old proxy secret
        out("Restart both so they read it:  docker compose restart")
    else:
        out("Restart the proxy so it reads it:  docker compose restart proxy")
    return 0


def _notify():
    """The quick start's notification transports. Web Push needs nothing but the approval site.

    Room for the push relay (docs/proposals/app-store-release.md 3.9): once the broker has the `relay` transport,
    the quick start turns it on by default, so the App Store app works with no keys. Until then ASB_RELAY_URL is
    only passed through when set (an older broker then stops at startup with "unknown notify transport")."""
    out = [{"type": "webpush"}]
    relay = os.environ.get("ASB_RELAY_URL", "").strip()
    if relay:
        out.append({"type": "relay", "url": relay})
    return out


def build_config(p=None):
    p = p or paths()
    user = _read(p["user"]) if os.path.exists(p["user"]) else "admin"
    cfg = {
        "backend": {"type": "local", "path": p["store"],
                    "key_source": {"type": "file", "path": p["key"]}, "idle_timeout": 300},
        "approve_base_url": approve_url(),
        "allowed_user": user,
        "identity_header": "X-ASB-User",
        "approval_proxy_secret_file": p["proxy_secret"],
        "audit_log": p["audit"],
        "notify": _notify(),
    }
    pip = proxy_ip()
    if pip:
        cidr = [pip + "/32"]
        cfg.update({
            "trusted_proxies": cidr,            # the client API: the real client from X-Forwarded-For
            "client_api_allow_direct": True,    # and still 127.0.0.1:8800 for agents on the Docker host
            "approval_trusted_proxies": cidr,
            "approval_trusted_peers": cidr,     # the approval site: only the proxy, and it must send the secret
        })
    if os.path.exists(p["overrides"]):
        try:
            with open(p["overrides"]) as f:
                extra = json.load(f)
        except (OSError, ValueError) as e:
            raise SetupError(f"{p['overrides']} is not valid JSON: {e}") from None
        if not isinstance(extra, dict):
            raise SetupError(f"{p['overrides']} must hold a JSON object")
        cfg.update(extra)
    if os.environ.get("BROKER_CONFIG"):
        cfg.update(json.loads(os.environ["BROKER_CONFIG"]))
    return cfg


def cmd_config(args, out=print):
    out(json.dumps(build_config(), indent=2))
    return 0


def cmd_start(args, out=print):
    p = paths()
    if not is_set_up(p):
        print("Agent Secret Broker is not set up yet. Run, once:\n"
              "    docker compose run --rm broker setup\n"
              "then `docker compose up -d` again.", file=sys.stderr, flush=True)
        return NOT_SET_UP
    ensure_proxy_files(p)
    if not os.path.exists(p["hash"]):
        print("warning: no approver login in the proxy volume; run "
              "`docker compose run --rm broker reset-password`", file=sys.stderr, flush=True)
    cfg = build_config(p)
    env = dict(os.environ, BROKER_CONFIG=json.dumps(cfg))
    print(f"quick start: approval site {cfg['approve_base_url']}, client API {api_url()}", flush=True)
    os.execve(sys.executable, [sys.executable, "-m", "secret_broker"], env)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m secret_broker.quickstart",
                                 description="First-run setup and start for the self-hosted quick start.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("setup", help="create the store, its key and the approver login (once)").set_defaults(fn=cmd_setup)
    sub.add_parser("start", help="run the broker with the quick-start config").set_defaults(fn=cmd_start)
    sub.add_parser("reset-password", help="a new approver password").set_defaults(fn=cmd_reset_password)
    sub.add_parser("config", help="print the config `start` uses (no secrets)").set_defaults(fn=cmd_config)
    args = ap.parse_args(argv)
    try:
        return args.fn(args)
    except SetupError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
