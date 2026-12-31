"""Lasting approvals made from a request's card or an app: "keep approving for the next N minutes", or Always.

Two kinds are offered (docs/proposals/approval-options-inventory.md, decided 2026-12-30), each for N minutes
(`timed_grants.durations`, at most 60) or Always (no expiry, revoked by hand):

- `risk`: every use of this credential set by this client rated at or below the rating it was made at, whatever the
  method or kind of use; never a script the broker cannot read; never an unrated request;
- `any`: every use of this credential set by this client, whatever its rating (a separate, confirmed choice). A
  timed one also covers a script the broker cannot read (its confirmation says so); an Always never does.

Both are for exactly the same SET of secret names and the requesting client only. A remote command (`exec`) or an SSH
signature (`ssh_sign`) grant is pinned to the server's verified host key and the login account, never a host name. A
grant never covers storing a credential. On a root command the `risk` kind is a root grant (kind `root`: every root
command from this machine, timed only). Matching is approvalopts.covers.

Grants of the older kinds (`exact`, `ceiling`, `host`) still load and match until they expire; nothing makes new ones.

A timed grant expires at an absolute deadline (no sliding extension); an Always has `expires_at` None. Either can be
revoked early. Grants are persisted (names, times, the creator and a request fingerprint; no values, no tokens) under
`approval_grants`, so a broker restart does not drop them and a broker from before this format ignores them. Grants
saved in the older keys (`grants`, `client_grants`, `exec_grants`) are converted once on load, never wider: an old exec
grant is pinned to the host key its host is pinned to now, or dropped.

A timed grant is capped by `timed_grants.max_risk` (default `high`: no cap) and needs `timed_grants.enabled`. An Always
needs `risk.auto_approve_max` other than `none` for its client. The older Always approvals in a credential's vault
metadata (standing.py) keep working; no card makes new ones.

This module holds the store, config validation and persistence. The decision
hooks live in broker.py (`Broker._grant_create`, `Broker._grant_claim`, `Broker.decide_via`).

Audit note for anything that exposes audit events to the agent side: the
`grant_*` events and the `grant_id` / `grant_left_s` fields describe approval
context. Treat them like policy events and show a grant-approved request as a
plain "approved"; never reveal which secrets currently have a grant.
"""
import hashlib
import json
import os
import secrets
import threading
import time

from . import clients as clients_mod
from . import risk as risk_mod

ELIGIBLE_MODES = ("http", "ssh_sign", "env", "exec")
LEGACY = "legacy"           # grants saved before they recorded a mode: http and ssh_sign only
MODE_LABEL = {"http": "web", "env": "run-with-secret", "ssh_sign": "ssh", "exec": "remote command",
              LEGACY: "web, ssh"}
RISK_LEVELS = risk_mod.LEVELS


def exec_target(spec):
    """(host, port, account) of a remote command: what an exec grant is pinned to."""
    spec = spec or {}
    return (str(spec.get("host") or "").lower(), int(spec.get("port") or 22), str(spec.get("user") or ""))


def _target_of(mode, g):
    t = g.get("target")
    return tuple(t) if mode == "exec" and t is not None else None


def key_of(g):
    """The store key of a grant: (set of names, mode, client, exec target or None)."""
    return (frozenset(g["secrets"]), g["mode"], g["client"], _target_of(g["mode"], g))
READ_METHODS = ("GET", "HEAD", "OPTIONS")


def scope_for(mode, spec):
    """'read' when the approved request was a safe http method, else 'any'."""
    if mode == "http" and str((spec or {}).get("method", "")).upper() in READ_METHODS:
        return "read"
    return "any"


def _binding(spec):
    from . import standing
    return standing.script_binding(spec)


def covers(grant, mode, spec):
    """True when `grant` (by scope) may approve a later request."""
    if mode == "env" and grant.get("mode") != "env":
        return False
    if (mode == "exec") != (grant.get("mode") == "exec"):
        return False        # an exec grant covers only remote commands, and only an exec grant covers them
    if mode == "exec":
        # the same pinned host, port and account; the risk ceiling is checked by the caller
        return grant.get("target") is not None and tuple(grant["target"]) == exec_target(spec)
    if grant.get("scripts") is not None and (mode != "env" or grant["scripts"] != _binding(spec)):
        return False        # bound to one script's exact text: anything else asks
    if grant["scope"] == "any":
        return True
    return mode == "http" and str((spec or {}).get("method", "")).upper() in READ_METHODS
# `kinds` lists the old kinds too (exact, ceiling, host): no card offers them, but a grant made before stays usable
# until it expires while its kind is listed. `risk` is offered when `risk` or `ceiling` is listed (a config written
# before 2026-12-30 that listed ceiling keeps "up to this rating").
DEFAULTS = {"enabled": True, "durations": [5, 15, 30, 60], "max_minutes": 60, "max_risk": "high",
            "kinds": ["exact", "ceiling", "risk", "any", "root", "host"], "host_durations": [15, 60, 240]}
MAX_DURATIONS = 6
HARD_MAX_MINUTES = 60                       # the approval options' hard cap (decided: Q5)
LEGACY_MAX_MINUTES = 24 * 60                # still accepted in the config, clipped to HARD_MAX_MINUTES
RISK_CEILINGS = risk_mod.AUTO_MAX          # none|low|medium|high
GRANT_KINDS = ("exact", "ceiling", "any")
RISK_KIND = "risk"          # every use rated at or below a level (approvalopts.RISK)
OFFERED_KINDS = (RISK_KIND, "any")
# Root commands (`asb sudo`, mode sudo): their own kind, never one of the three above. A root grant names no
# credential, is for exactly one enrolled client (the machine's sudo client, through its root helper) and covers only
# root commands from it; nothing else covers a root command (approvalopts.covers, Broker._root_grant_claim).
ROOT_KIND = "root"
ROOT_MODE = "sudo"
ROOT_TARGET = ["root-helper", "root"]     # through the root helper, as root (sudomode.TARGET_USERS)
# A host grant (kind `host`): every remote command (`exec`), or every SSH login (`ssh_sign`), to one server's verified
# host key as one account, with this credential set, from one client, whatever the command or its risk rating, for
# up to HOST_HARD_MAX_MINUTES. Its durations are `timed_grants.host_durations` (the other kinds stay capped at 60
# minutes). It covers only its own mode family on its own target (approvalopts.covers).
HOST_KIND = "host"
HOST_MODES = ("exec", "ssh_sign")
HOST_HARD_MAX_MINUTES = 8 * 60
STORE_KINDS = ("exact", "ceiling", RISK_KIND, "any", ROOT_KIND, HOST_KIND)
# the order grants are tried in (narrowest first): a host grant is narrower than `any`
CLAIM_ORDER = ("exact", "ceiling", RISK_KIND, HOST_KIND, "any", ROOT_KIND)


def offered_kinds(cfg):
    """The kinds a card may offer under `timed_grants` (`cfg`), in display order: `risk` when `risk` or the old
    `ceiling` is listed, `any` when listed."""
    k = cfg.get("kinds", ())
    return [x for x in OFFERED_KINDS if x in k or (x == RISK_KIND and "ceiling" in k)]


def is_always(g):
    """An Always grant: no expiry."""
    return g.get("expires_at") is None
MAX_PER_SET = 20                            # active grants per credential set
MAX_PER_CLIENT = 50                         # active grants per client


def parse_config(raw, field="timed_grants"):
    """Validate the `timed_grants` object -> normalized dict. Raises ValueError
    naming the offending field."""
    if raw is None:
        raw = {}
    if not isinstance(raw, dict):
        raise ValueError(f"{field} must be an object")
    unknown = sorted(set(raw) - set(DEFAULTS))
    if unknown:
        raise ValueError(f"{field}.{unknown[0]} is not a known setting")
    out = dict(DEFAULTS)
    out.update(raw)
    if not isinstance(out["enabled"], bool):
        raise ValueError(f"{field}.enabled must be true or false")

    def whole(v):
        return isinstance(v, int) and not isinstance(v, bool)
    mm = out["max_minutes"]
    if not whole(mm) or not 1 <= mm <= LEGACY_MAX_MINUTES:
        raise ValueError(f"{field}.max_minutes must be a whole number of minutes, 1-{LEGACY_MAX_MINUTES}")
    d = out["durations"]
    if not isinstance(d, list) or not 1 <= len(d) <= MAX_DURATIONS:
        raise ValueError(f"{field}.durations must be a list of 1-{MAX_DURATIONS} minute values")
    if not all(whole(x) and x > 0 for x in d):
        raise ValueError(f"{field}.durations must be whole numbers of minutes greater than 0")
    if any(x > mm for x in d):
        raise ValueError(f"{field}.durations must not exceed {field}.max_minutes ({mm})")
    if len(set(d)) != len(d):
        raise ValueError(f"{field}.durations must not repeat a value")
    # a grant never lasts longer than HARD_MAX_MINUTES: a config written for the old 24 h limit still loads, clipped
    out["max_minutes"] = min(mm, HARD_MAX_MINUTES)
    out["durations"] = sorted(x for x in d if x <= out["max_minutes"]) or [out["max_minutes"]]
    if out["max_risk"] not in RISK_CEILINGS:
        raise ValueError(f"{field}.max_risk must be one of {', '.join(RISK_CEILINGS)}")
    k = out["kinds"]
    if (not isinstance(k, list) or not k or any(x not in STORE_KINDS for x in k) or len(set(k)) != len(k)):
        raise ValueError(f"{field}.kinds must be a non-empty list of {', '.join(STORE_KINDS)}")
    # `root` (a root command's grant, see sudomode) and `host` are listed like the others: a list without one offers none
    out["kinds"] = [x for x in STORE_KINDS if x in k]
    hd = out["host_durations"]
    if not isinstance(hd, list) or not 1 <= len(hd) <= MAX_DURATIONS:
        raise ValueError(f"{field}.host_durations must be a list of 1-{MAX_DURATIONS} minute values")
    if not all(whole(x) and 0 < x <= HOST_HARD_MAX_MINUTES for x in hd):
        raise ValueError(f"{field}.host_durations must be whole numbers of minutes from 1 to {HOST_HARD_MAX_MINUTES}")
    if len(set(hd)) != len(hd):
        raise ValueError(f"{field}.host_durations must not repeat a value")
    out["host_durations"] = sorted(hd)
    return out


def describe(cfg, auto_max="low"):
    """One line for the Settings page."""
    ceil = cfg["max_risk"]
    if not cfg["enabled"]:
        timed = "timed grants off"
    else:
        lim = ("(no ceiling)" if ceil == "high" else "(never used)" if ceil == "none"
               else f"(up to {ceil} risk)")
        timed = (f"timed grants {lim} " + "/".join(str(m) for m in cfg["durations"]) + " min ("
                 + ", ".join(offered_kinds(cfg)) + ")")
    always = ("Always off (risk.auto_approve_max none)" if auto_max == "none"
              else f"Always on (risk, any; older standing approvals up to {auto_max} risk, or the level of the "
                   "request each was chosen on)")
    return f"Standing approvals: {timed}; {always}"


def store_key(g):
    """The store key of a grant: a grant made again with the same key replaces (and restarts) the old one. Its
    ceiling and whether it is an Always are part of it, so a timed grant never replaces an Always and a lower
    ceiling never replaces a higher one (each is kept beside the other)."""
    t = tuple(g["target"]) if g.get("target") else None
    m = g.get("match")
    if m is None and g.get("bounds") is not None:     # exact session grants differ by their bounds
        m = "bounds:" + hashlib.sha256(json.dumps(g["bounds"], sort_keys=True).encode()).hexdigest()
    return (frozenset(g["secrets"]), g["mode"], g["client"], g.get("kind", "any"), t, m, g.get("max_risk"),
            is_always(g))


FAMILIES = ("http", "env", "exec", "ssh_sign", "http_session", "ws_session", "ws_message", "*", LEGACY, ROOT_MODE)


class GrantStore:
    """Timed and Always grants (kinds risk and any; root; and the older exact, ceiling and host), mirrored to a small
    JSON file.

    A grant: {id, kind, secrets (exact set), mode (a family, `*` for kind any, `legacy`), client (an id or `*`),
    target ([host key fp, account] for exec / ssh, else absent), match (exact: the request fingerprint), bounds
    (exact sessions: a parsed session rule), max_risk (ceiling), methods (migrated reads-only grants), origin (the
    family it was made on), minutes, created_at, expires_at, created_by, channel, request_id}. Matching is
    approvalopts.covers; this class only keeps, expires, persists and lists them. Saved under `approval_grants`
    (format 6), which a broker from before this ignores, so a downgrade drops them instead of widening them; the
    older keys are read once and converted (never wider, see _migrate).
    `on_event(name, **fields)` receives audit records; it must not call back in.
    """

    def __init__(self, path, on_event, clock=time.time, max_minutes=60, resolve_exec=None,
                 host_max_minutes=HOST_HARD_MAX_MINUTES):
        self._path = path
        self._log = on_event
        self._clock = clock
        self._max_s = min(max_minutes, HARD_MAX_MINUTES) * 60
        self._host_max_s = min(host_max_minutes, HOST_HARD_MAX_MINUTES) * 60
        self._lock = threading.Lock()
        self._by_key = {}
        # (secret names, host, port, account) -> pinned host key fingerprint or None: converts a saved exec grant
        self._resolve_exec = resolve_exec

    # -- persistence -------------------------------------------------------
    def _migrate(self, raw_g, source):
        """An entry from the pre-format-6 keys -> the new shape, never wider than it was; raises ValueError."""
        names = sorted({str(n)[:80] for n in raw_g["secrets"]})
        if not names or raw_g["scope"] not in ("read", "any"):
            raise ValueError("bad entry")
        mode = raw_g.get("mode") if raw_g.get("mode") in ELIGIBLE_MODES else LEGACY
        g = {"id": str(raw_g["id"])[:16], "secrets": names, "minutes": int(raw_g["minutes"]),
             "created_at": float(raw_g["created_at"]), "expires_at": float(raw_g["expires_at"]),
             "created_by": str(raw_g["created_by"])[:120], "channel": str(raw_g.get("channel") or "")[:20],
             "request_id": str(raw_g.get("request_id") or "")[:64],
             "client": clients_mod.parse_scope(raw_g.get("client")) if source != "grants" else clients_mod.ANY,
             "origin": mode if mode != LEGACY else "http"}
        if mode == "exec":
            t = raw_g["target"]
            if (not isinstance(t, list) or len(t) != 3 or not isinstance(t[0], str) or not t[0]
                    or not isinstance(t[2], str) or not t[2] or isinstance(t[1], bool)
                    or not isinstance(t[1], int) or not 0 < t[1] < 65536 or raw_g["max_risk"] not in RISK_LEVELS):
                raise ValueError("bad exec grant")
            fp = self._resolve_exec(names, t[0].lower(), t[1], t[2]) if self._resolve_exec else None
            if not fp:
                return None             # its host is no longer pinned: dropped, never widened to a name
            g.update(kind="ceiling", mode="exec", target=[fp, t[2][:64]], max_risk=raw_g["max_risk"])
        elif raw_g["scope"] == "read":
            # a reads-only grant only ever covered web GET/HEAD/OPTIONS, whatever mode it recorded (a mode-less one
            # included): it stays exactly that. One recorded for another mode covered nothing, so it is dropped.
            if mode not in ("http", LEGACY):
                return "a reads-only grant for this mode covered nothing"
            g.update(kind="any", mode="http", origin="http", methods=list(READ_METHODS))
        else:
            g.update(kind="any", mode=mode)
        return g

    @staticmethod
    def _check_root(names, kind, mode, client, target):
        """A root grant is exactly: no names, mode sudo, one concrete client, the root-helper target; and only a root
        grant has mode sudo. Raises ValueError otherwise."""
        if (kind == ROOT_KIND) != (mode == ROOT_MODE):
            raise ValueError("a root grant has mode sudo, and only a root grant does")
        if kind == ROOT_KIND and (names or client in (clients_mod.ANY, None)
                                  or list(target or ()) != ROOT_TARGET):
            raise ValueError("a root grant names no credential and is for one enrolled client")

    def _cap_s(self, kind):
        """The longest a grant of `kind` may last, in seconds."""
        return self._host_max_s if kind == HOST_KIND else self._max_s

    @staticmethod
    def _check_host(names, kind, mode, client, target):
        """A host grant is exactly: a credential set, mode exec or ssh_sign, one concrete client, a [host key, account]
        target. Raises ValueError otherwise."""
        if kind != HOST_KIND:
            return
        if (not names or mode not in HOST_MODES or client in (clients_mod.ANY, None)
                or not isinstance(target, (list, tuple)) or len(target) != 2
                or not all(isinstance(x, str) and x for x in target)):
            raise ValueError("a host grant is for one credential set, one client and one pinned server and account")

    @staticmethod
    def _parse_new(raw_g):
        names = sorted({str(n)[:80] for n in raw_g["secrets"]})
        kind, mode = raw_g["kind"], raw_g["mode"]
        if (not names and kind != ROOT_KIND) or kind not in STORE_KINDS or mode not in FAMILIES:
            raise ValueError("bad entry")
        GrantStore._check_root(names, kind, mode, clients_mod.parse_scope(raw_g.get("client")), raw_g.get("target"))
        GrantStore._check_host(names, kind, mode, clients_mod.parse_scope(raw_g.get("client")), raw_g.get("target"))
        g = {"id": str(raw_g["id"])[:16], "secrets": names, "kind": kind, "mode": mode,
             "client": clients_mod.parse_scope(raw_g.get("client")),
             "minutes": None if raw_g["expires_at"] is None else int(raw_g["minutes"]),
             "created_at": float(raw_g["created_at"]),
             "expires_at": None if raw_g["expires_at"] is None else float(raw_g["expires_at"]),
             "created_by": str(raw_g["created_by"])[:120], "channel": str(raw_g.get("channel") or "")[:20],
             "request_id": str(raw_g.get("request_id") or "")[:64],
             "origin": str(raw_g.get("origin") or mode)[:20]}
        t = raw_g.get("target")
        if t is not None:
            if (not isinstance(t, list) or len(t) != 2 or not all(isinstance(x, str) and x for x in t)):
                raise ValueError("bad target")
            g["target"] = [t[0][:100], t[1][:64]]
        if kind == "exact":
            if raw_g.get("bounds") is not None:
                from . import approvalopts      # late: approvalopts is the matcher, this module only stores
                rule = approvalopts.bounds_rule(raw_g["bounds"])
                if rule["mode"] != mode:
                    raise ValueError("bad bounds")
                g["bounds"] = approvalopts.bounds_json(rule)
            elif not (isinstance(raw_g.get("match"), str) and raw_g["match"].startswith("sha256:")):
                raise ValueError("bad match")
            else:
                g["match"] = raw_g["match"][:80]
        if kind in ("ceiling", RISK_KIND):
            if raw_g.get("max_risk") not in RISK_LEVELS:
                raise ValueError("bad ceiling")
            g["max_risk"] = raw_g["max_risk"]
        if g["expires_at"] is None and (kind not in OFFERED_KINDS or g["client"] in (clients_mod.ANY, None)):
            raise ValueError("an Always grant is of an offered kind, for one client")
        if raw_g.get("methods") is not None:
            if not isinstance(raw_g["methods"], list) or any(m not in READ_METHODS for m in raw_g["methods"]):
                raise ValueError("bad methods")
            g["methods"] = list(raw_g["methods"])
        if (mode == "exec" or g["origin"] == "exec") and not g.get("target"):
            raise ValueError("an exec grant needs a target")      # made on a remote command: pinned to its host
        if ((g["kind"] == RISK_KIND or is_always(g)) and not g.get("target")
                and (g["origin"] == "ssh_sign" or mode in ("ssh_sign", LEGACY))):
            raise ValueError("an ssh risk or Always grant needs a target")   # only a timed `any`: unverified login
        return g

    def load(self):
        """Read the file, dropping expired or implausible entries. A corrupt file fails closed: no grants, and an
        audit warning."""
        if not self._path or not os.path.exists(self._path):
            return
        try:
            with open(self._path) as f:
                data = json.load(f)
            if not isinstance(data, dict):
                raise ValueError("not an object")
            parts = []
            for key in ("grants", "client_grants", "exec_grants", "approval_grants"):
                items = data.get(key, [])
                if not isinstance(items, list):
                    raise ValueError(f"{key} is not a list")
                parts.append((key, items))
        except (OSError, ValueError, KeyError, TypeError) as e:
            self._log("grants_file_corrupt", warning="grants file ignored: no grants loaded",
                      error=str(e)[:120])
            return
        now = self._clock()
        migrated = False
        with self._lock:
            for key, items in parts:
                for raw_g in items:
                    try:
                        g = self._parse_new(raw_g) if key == "approval_grants" else self._migrate(raw_g, key)
                    except (KeyError, TypeError, ValueError, AttributeError):
                        self._log("grants_file_corrupt", warning="skipped a malformed grant entry")
                        continue
                    migrated = migrated or key != "approval_grants"
                    if g is None or isinstance(g, str):
                        self._log("grant_dropped", grant_id=str(raw_g.get("id"))[:16],
                                  secrets=raw_g.get("secrets"), reason=g or "its host is no longer pinned")
                        continue
                    if is_always(g):
                        if g["created_at"] > now + 60:
                            self._log("grant_dropped", grant_id=g["id"], secrets=g["secrets"],
                                      reason="created in the future")
                            continue
                        self._by_key[store_key(g)] = g
                        continue
                    if g["expires_at"] <= now:
                        self._log("grant_expired", grant_id=g["id"], secrets=g["secrets"],
                                  expires_at=g["expires_at"], created_by=g["created_by"],
                                  note="expired while the broker was down")
                        continue
                    cap_s = self._cap_s(g["kind"])
                    longest = min(cap_s, max(0, g["minutes"]) * 60)
                    if g["expires_at"] - g["created_at"] > longest + 60 or g["expires_at"] - now > cap_s + 60:
                        # clipped to its own length and the hard cap, from its creation (an old grant may have been
                        # made for longer; a deadline past its own length was not written by this broker)
                        g["expires_at"] = min(g["expires_at"], g["created_at"] + longest)
                        g["minutes"] = min(g["minutes"], cap_s // 60)
                        if g["expires_at"] <= now:
                            self._log("grant_dropped", grant_id=g["id"], secrets=g["secrets"],
                                      reason="deadline is further out than max_minutes allows")
                            continue
                    if g["created_at"] > now + 60 or g["expires_at"] > now + cap_s + 60:
                        # made "in the future" (a clock that went back, or an edited file): clipping from its own
                        # creation would still leave it longer than the cap from now, so it is not kept at all
                        self._log("grant_dropped", grant_id=g["id"], secrets=g["secrets"],
                                  reason="created in the future or past the cap from now")
                        continue
                    self._by_key[store_key(g)] = g
            if migrated:
                self._save_locked()

    def _save_locked(self):
        if not self._path:
            return
        data = {"version": 6, "approval_grants": sorted(self._by_key.values(), key=lambda g: g["id"])}
        tmp = f"{self._path}.tmp"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(data, f, indent=1)
            os.replace(tmp, self._path)
        except OSError as e:
            self._log("grants_file_write_failed", warning="grants are kept in memory only",
                      error=str(e)[:120])

    # -- operations --------------------------------------------------------
    def _expire_locked(self):
        now = self._clock()
        gone = [g for g in self._by_key.values() if not is_always(g) and g["expires_at"] <= now]
        for g in gone:
            del self._by_key[store_key(g)]
            self._log("grant_expired", grant_id=g["id"], secrets=g["secrets"], mode=g["mode"],
                      grant_kind=g.get("kind"), client_id=g["client"],
                      expires_at=g["expires_at"], created_by=g["created_by"])
        if gone:
            self._save_locked()
        return gone

    def forget(self):
        """Drop every timed grant from memory without touching the file (timed grants off: kept, unused). Always
        grants stay: they do not depend on timed grants."""
        with self._lock:
            for k in [k for k, g in self._by_key.items() if not is_always(g)]:
                del self._by_key[k]

    def sweep(self):
        with self._lock:
            return self._expire_locked()

    def add(self, names, minutes, kind, mode, created_by, channel, request_id, client=clients_mod.ANY,
            target=None, match=None, bounds=None, max_risk=None, origin=None, check=None):
        """Record a grant (`minutes` None: an Always, no expiry). Returns the new grant (a copy), None when `check`
        (called under the store lock) refused, or the string "cap" when a cap is reached. Raises ValueError for a
        malformed grant."""
        if kind not in STORE_KINDS:
            raise ValueError("unknown grant kind")
        if mode not in FAMILIES:
            raise ValueError("unknown grant mode")
        self._check_root(sorted(frozenset(names)), kind, mode, client, target)
        self._check_host(sorted(frozenset(names)), kind, mode, client, target)
        if kind == "exact" and match is None and bounds is None:
            raise ValueError("an exact grant needs a fingerprint or bounds")
        if kind in ("ceiling", RISK_KIND) and max_risk not in RISK_LEVELS:
            raise ValueError("a ceiling grant needs a risk level")
        if minutes is None and (kind not in OFFERED_KINDS or client in (clients_mod.ANY, None)):
            raise ValueError("an Always grant is of an offered kind, for one client")
        if (mode == "exec" or origin == "exec") and not target:
            raise ValueError("an exec grant needs a target")
        if ((kind == RISK_KIND or minutes is None) and not target
                and (origin == "ssh_sign" or mode in ("ssh_sign", LEGACY))):
            raise ValueError("an ssh risk or Always grant needs a target")
        now = self._clock()
        minutes = None if minutes is None else min(int(minutes), self._cap_s(kind) // 60)
        g = {"id": secrets.token_hex(4), "kind": kind, "secrets": sorted(frozenset(names)), "mode": mode,
             "client": client, "minutes": minutes, "created_at": now,
             "expires_at": None if minutes is None else now + minutes * 60,
             "created_by": created_by, "channel": channel, "request_id": request_id or "",
             "origin": origin or mode}
        if target:
            g["target"] = list(target)
        if match is not None:
            g["match"] = match
        if bounds is not None:
            g["bounds"] = bounds
        if max_risk is not None and kind in ("ceiling", RISK_KIND):
            g["max_risk"] = max_risk
        key = store_key(g)
        with self._lock:
            self._expire_locked()
            if check is not None and not check():
                return None
            if key not in self._by_key:
                same_set = sum(frozenset(x["secrets"]) == key[0] for x in self._by_key.values())
                same_client = sum(x["client"] == client for x in self._by_key.values())
                if same_set >= MAX_PER_SET or same_client >= MAX_PER_CLIENT:
                    return "cap"
            self._by_key[key] = g
            self._save_locked()
        return dict(g)

    def candidates(self, names, client):
        """Active grants for exactly this set of names that apply to `client` (its own, then any-client ones; never
        another client's), narrowest kind first. With no client, only any-client grants."""
        order = {k: i for i, k in enumerate(CLAIM_ORDER)}
        want = frozenset(names)
        with self._lock:
            self._expire_locked()
            found = [dict(g) for g in self._by_key.values() if frozenset(g["secrets"]) == want
                     and g["client"] in (client, clients_mod.ANY)]
        return sorted(found, key=lambda g: (order.get(g.get("kind"), 9), g["client"] == clients_mod.ANY))

    def active(self):
        with self._lock:
            self._expire_locked()
            return sorted((dict(g) for g in self._by_key.values()),
                          key=lambda g: float("inf") if is_always(g) else g["expires_at"])

    def revoke_client(self, client):
        """Remove every grant scoped to one client; returns them."""
        with self._lock:
            gone = [g for g in self._by_key.values() if g["client"] == client]
            for g in gone:
                del self._by_key[store_key(g)]
            if gone:
                self._save_locked()
            return [dict(g) for g in gone]

    def revoke_all(self, client=None):
        """Remove every timed grant (or every one made for client id `client`); returns them. Always grants stay
        (each is revoked by itself, or with its client)."""
        with self._lock:
            keys = [k for k, g in self._by_key.items()
                    if not is_always(g) and (client is None or g["client"] == client)]
            gone = [self._by_key.pop(k) for k in keys]
            if gone:
                self._save_locked()
            return [dict(g) for g in gone]

    def revoke(self, grant_id):
        """Remove a grant by id; returns it, or None when not active."""
        with self._lock:
            self._expire_locked()
            for key, g in list(self._by_key.items()):
                if g["id"] == grant_id:
                    del self._by_key[key]
                    self._save_locked()
                    return dict(g)
        return None

    def left_s(self, g):
        """Seconds left; None for an Always."""
        if is_always(g):
            return None
        return max(0, int(g["expires_at"] - self._clock()))
