"""Approval options: what a grant made from a request's card covers (docs/proposals/approval-options-inventory.md).

A card (and an app) offers approve once, or one of two lasting approvals, each for N minutes or Always (no expiry):

- `risk` ("Up to <rating>"): every use of this credential set by this client rated at or below this request's rating,
  whatever the method, mode family or request kind; never a script the broker cannot read. Offered on a rated request
  only.
- `any` ("Everything on this credential"): every use of this credential set by this client, whatever its rating (a
  separate, confirmed choice).

Both are bound to the exact credential set and the requesting client. For `exec` and `ssh_sign` (an SSH key) both stay
pinned to the server's verified host key and the login account, never a host name (decided 2026-12-30). A root command
(`asb sudo`) has no credential: its `risk` grant is a root grant (grants.ROOT_KIND, every root command from this
machine; a root command is always rated high), matched by `covers_root`.

Grants made before 2026-12-30 keep working until they expire, with their old kinds: `exact` (this exact request again),
`ceiling` (one mode family up to a rating) and `host` (every remote command or login on one server). No card offers
them any more.

The grant record and its store are in grants.py; the decision hooks are in broker.py (`Broker._standing_claim`,
`Broker._grant_create`). This module is pure: it reads validated request specs and grant dicts, never the catalog, the
clock or the network.
"""
import hashlib
import json

from . import risk as risk_mod
from . import scripts as scripts_mod
from . import sessionrules

RISK = "risk"
KINDS = (RISK, "any")       # what a card offers, timed or Always
LEGACY_KINDS = ("exact", "ceiling")     # still matched until they expire, never offered
HOST = "host"               # every remote command (or SSH login) on one pinned server as one account (grants.HOST_KIND)
ANY_FAMILY = "*"
SSH_FAMILIES = ("exec", "ssh_sign")
LABEL = {"exact": "this exact request", "ceiling": "up to this rating", RISK: "up to this risk level",
         "any": "everything on this credential"}
FAMILY_LABEL = {"http": "web calls", "env": "run-with-secret (the value is released to this machine)",
                "exec": "remote commands", "ssh_sign": "SSH logins", "http_session": "HTTP sessions",
                "ws_session": "WebSocket sessions", "ws_message": "held WebSocket messages"}
# what the `any` kind covers for a credential that is not an SSH key, and for one that is
PLAIN_FAMILIES = ("http", "env", "http_session", "ws_session", "ws_message")


def family(mode, spec):
    """The mode family a request belongs to, or None for a mode no grant ever covers."""
    if mode == "session":
        return "ws_session" if (spec or {}).get("kind") == "ws" else "http_session"
    if mode in ("http", "env", "exec", "ssh_sign", "ws_message"):
        if mode == "http" and (spec or {}).get("store_as"):
            return None         # creates a credential: a human, every time
        return mode
    return None


def _digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _body_digest(spec):
    if spec.get("body_b64") is not None:
        return "b64:" + hashlib.sha256(str(spec["body_b64"]).encode()).hexdigest()
    if spec.get("body") is not None:
        return "text:" + hashlib.sha256(str(spec["body"]).encode()).hexdigest()
    return None


def code_from_stdin(spec):
    """True when an env command reads code from standard input (a `-` operand or a stdin marker): what it runs is in
    no argument and no file, so not even an exact repeat can be covered."""
    spec = spec or {}
    if any(s.get("stdin") for s in spec.get("scripts") or []):
        return True
    return any(p == "-" for p in scripts_mod.argv_runs_script(spec.get("argv") or []))


def _verified_hashes(spec):
    """The script hashes of an env request whose text the broker verified itself; None when an entry that was sent
    does not verify (so an exact grant is never keyed on a hash the client merely claimed)."""
    out = []
    for s in spec.get("scripts") or []:
        if not s.get("sha256"):
            continue
        if "hash_verified" in s:
            # scripts.validate checked the hash against the text as sent; the stored text is cleaned and scrubbed
            # for display (CRLF, token-like strings), so it is not what the hash is of and must not be re-hashed
            if s["hash_verified"] is not True:
                return None
        elif s.get("truncated") or "text" not in s or hashlib.sha256(s["text"].encode()).hexdigest() != s["sha256"]:
            return None
        out.append(s["sha256"])
    return sorted(set(out))


def fingerprint(mode, spec, target=None):
    """'sha256:<hex>' naming "this exact request" (option 2), or None when the request has none. Computed from the
    validated spec the card shows, never from a hash a client sent. Session modes have bounds instead (bounds())."""
    spec = spec or {}
    fam = family(mode, spec)
    if fam == "http":
        obj = {"m": str(spec.get("method", "")).upper(), "u": spec.get("url"), "b": _body_digest(spec),
               "h": sorted((str(k).lower(), str(v)) for k, v in (spec.get("headers") or {}).items())}
    elif fam == "env":
        if code_from_stdin(spec):
            return None
        hashes = _verified_hashes(spec)
        if hashes is None:
            return None
        obj = {"a": list(spec.get("argv") or []), "c": spec.get("cwd"), "s": hashes}
    elif fam == "exec":
        if target is None:
            return None
        if "script" in spec:
            text = spec["script"].get("text") or ""
            obj = {"t": list(target), "s": hashlib.sha256(text.encode()).hexdigest(),
                   "i": spec["script"].get("interpreter")}
        else:
            obj = {"t": list(target), "c": spec.get("command")}
    elif fam == "ssh_sign":
        if target is None:
            return None
        obj = {"t": list(target)}
    elif fam == "ws_message":
        # the message type and the frame's bytes; not which open session it is on (design 3.2): the grant is still
        # for this credential set and client
        obj = {"y": spec.get("type"), "h": spec.get("sha256")}
    else:
        return None
    return "sha256:" + _digest({"f": fam, **obj})


def bounds(mode, spec):
    """For a session open request: the parsed session rule that bounds "this exact request" (its hosts and methods, or
    its WebSocket url; the card's final limits). None when the manifest cannot be described exactly."""
    fam = family(mode, spec)
    if fam not in ("http_session", "ws_session"):
        return None
    sp = spec or {}
    ttl, calls = sp.get("final") or (sp.get("ttl_s"), sp.get("max_calls"))
    if sp.get("kind") == "ws":
        path, qmark, _ = str(sp.get("target") or "").partition("?")
        f = {"host": sp.get("host"), "scheme": sp.get("scheme"), "port": sp.get("port"), "path_prefix": path,
             "allow_query": bool(qmark), "max_ttl_s": ttl, "max_frames": calls}
    else:
        f = {"hosts": list(sp.get("hosts") or []), "methods": list(sp.get("methods") or []), "max_ttl_s": ttl,
             "max_calls": calls}
    try:
        rule = {**sessionrules.parse(fam, f, "grant"), "mode": fam}
    except (ValueError, TypeError, KeyError):
        return None
    if fam == "ws_session":
        rule["exact_target"] = str(sp.get("target") or "")   # this path and query only, not the paths below it
    return rule if _within(rule, fam, sp) is not None else None


def _within(rule, fam, spec):
    """sessionrules.within, plus the exact WebSocket path and query an exact grant was made on."""
    if "exact_target" in rule and str((spec or {}).get("target") or "") != rule["exact_target"]:
        return None
    return sessionrules.within({k: v for k, v in rule.items() if k != "exact_target"}, fam, spec)


def bounds_json(rule):
    """The stored (JSON) form of a bounds rule: its mode plus sessionrules.serialize (and a WebSocket grant's exact
    target)."""
    out = {"mode": rule["mode"], **sessionrules.serialize(rule)}
    if "exact_target" in rule:
        out["exact_target"] = rule["exact_target"]
    return out


def bounds_rule(stored):
    """A stored bounds object -> the parsed rule sessionrules.within takes; ValueError when malformed."""
    if not isinstance(stored, dict) or stored.get("mode") not in ("http_session", "ws_session"):
        raise ValueError("bad bounds")
    fam = stored["mode"]
    exact = stored.get("exact_target")
    if (fam == "ws_session") != isinstance(exact, str):
        raise ValueError("bad bounds")          # a WebSocket grant is for one path and query, always
    try:
        rule = {**sessionrules.parse(fam, {k: v for k, v in stored.items() if k not in ("mode", "exact_target")},
                                     "grant"), "mode": fam}
    except (TypeError, KeyError, AttributeError) as e:
        raise ValueError("bad bounds") from e
    if exact is not None:
        rule["exact_target"] = exact[:2048]
    return rule


def grant_limits(grant, v):
    """The final (ttl_s, calls) a session covered by an exact grant runs under, or None when it is not within."""
    try:
        rule = bounds_rule(grant.get("bounds"))
    except ValueError:
        return None
    return _within(rule, v["family"], v["spec"])


def view(mode, spec, names, client_id, level, target=None, hidden=False):
    """Everything a grant is matched against, computed once per request."""
    fam = family(mode, spec)
    return {"family": fam, "mode": mode, "names": frozenset(names), "client": client_id,
            "level": level if level in risk_mod.LEVELS else "high", "rated": level in risk_mod.LEVELS, "target": tuple(target) if target else None,
            "fp": fingerprint(mode, spec, target), "spec": spec or {}, "hidden": bool(hidden),
            "method": str((spec or {}).get("method", "")).upper()}


def covers(grant, v):
    """(True, None) when grant `grant` covers request view `v`, else (False, reason) with reason one of
    names, client, mode, target, fingerprint, bounds, method, script_not_visible, risk. The caller checks the
    deadline (the store drops expired grants) and the operator's timed_grants.max_risk cap. A root grant (kind
    `root`) never covers anything here, and a root command (mode sudo, family None) is never covered here: root
    grants are matched only by `covers_root`."""
    if grant.get("kind") == "root" or grant.get("mode") == "sudo" or v["mode"] == "sudo":
        return False, "mode"
    if frozenset(grant["secrets"]) != v["names"]:
        return False, "names"
    if v["family"] is None:
        return False, "mode"
    kind, gmode = grant.get("kind", "any"), grant["mode"]
    tgt = tuple(grant["target"]) if grant.get("target") else None
    if kind == HOST:
        # its own mode family only (remote commands, or SSH logins), on its own server and account, from its own
        # client; whatever the command or its risk rating (the operator's timed_grants.max_risk still caps it)
        if gmode not in SSH_FAMILIES or gmode != v["family"]:
            return False, "mode"
        if tgt is None or tgt != v["target"]:
            return False, "target"
        if not v["client"] or grant.get("client") != v["client"]:
            return False, "client"
        return True, None
    if kind == "exact":
        if gmode != v["family"]:
            return False, "mode"
        if v["family"] in ("http_session", "ws_session"):
            ok = grant.get("bounds") is not None and grant_limits(grant, v) is not None
            return (True, None) if ok else (False, "bounds")
        if v["family"] in SSH_FAMILIES and tgt != v["target"]:
            return False, "target"
        if v["fp"] is None and v["family"] == "env":
            return False, "script_not_visible"  # a script from stdin, or one the broker could not read
        return (True, None) if v["fp"] is not None and v["fp"] == grant.get("match") else (False, "fingerprint")
    if kind == "ceiling":
        if gmode != v["family"]:
            return False, "mode"
        if v["family"] in SSH_FAMILIES and (tgt is None or tgt != v["target"]):
            return False, "target"
        if v["hidden"]:
            return False, "script_not_visible"
        if risk_mod.rank(v["level"]) > risk_mod.rank(grant.get("max_risk") or "low"):
            return False, "risk"
        return True, None
    if kind not in ("any", RISK):
        return False, "mode"
    # kinds any and risk: every family the credential is used in (an SSH key: on its own server and account)
    ssh_made = tgt is not None or grant.get("origin") in SSH_FAMILIES or gmode in SSH_FAMILIES
    if ssh_made and v["family"] not in SSH_FAMILIES:
        return False, "mode"                    # made on an SSH key: never a web call, run-with-secret or session
    if gmode == "legacy":                       # saved before modes were recorded: web and ssh only
        if v["family"] not in ("http", "ssh_sign"):
            return False, "mode"
    elif gmode != ANY_FAMILY and gmode != v["family"]:
        return False, "mode"                    # a migrated grant keeps its one mode
    if v["family"] in SSH_FAMILIES:
        if tgt is None:
            # made on an ssh login with no verified server (or saved before servers were pinned): ssh signing for
            # any server, never a remote command
            made_on_ssh = grant.get("origin") == "ssh_sign" or gmode in ("legacy", "ssh_sign")
            if v["family"] != "ssh_sign" or not made_on_ssh:
                return False, "target"
        elif tgt != v["target"]:
            return False, "target"
    if grant.get("methods") and (v["family"] != "http" or v["method"] not in grant["methods"]):
        return False, "method"
    if gmode != ANY_FAMILY and v["hidden"]:
        return False, "script_not_visible"      # converted from before approval options: those never covered one
    if v["hidden"] and (kind == RISK or grant.get("expires_at", 0) is None):
        # a rating says nothing about a script the broker cannot read; and an Always never covers one
        return False, "script_not_visible"
    if kind == RISK and (not v.get("rated", True)
                         or risk_mod.rank(v["level"]) > risk_mod.rank(grant.get("max_risk") or "low")):
        return False, "risk"
    return True, None


def covers_root(grant, mode, client_id):
    """(True, None) when root grant `grant` covers a root command (mode sudo) from client `client_id`, else
    (False, reason): mode (not a root grant, or not a root command) or client (another machine). The caller checks
    the deadline (the store drops expired grants)."""
    if grant.get("kind") != "root" or grant.get("mode") != "sudo" or mode != "sudo":
        return False, "mode"
    if grant.get("secrets") or list(grant.get("target") or ()) != ["root-helper", "root"]:
        return False, "mode"
    if not client_id or grant.get("client") != client_id:
        return False, "client"
    return True, None


def any_families(is_ssh_key, target):
    """The families an `any` (or `risk`) grant covers, for the card's wording."""
    if is_ssh_key:
        return ("exec", "ssh_sign") if target else ("ssh_sign",)
    return PLAIN_FAMILIES


def covers_label(kind, family_name, names, level=None, where=None, is_ssh_key=False, target=None):
    """Plain words for what a grant of `kind` made from this request covers: the card, the Policies page and the apps
    all show this text. It never repeats the credential names (every page links a name where it shows one)."""
    cred = "this credential" if len(names) == 1 else "these credentials"   # the card and the row already name them
    at = f" on {where}" if where else ""
    if kind == HOST:
        if family_name == "ssh_sign":
            return f"every SSH login{' to ' + where if where else ''} with {cred}"
        return f"every remote command{at} with {cred}, whatever the command or its risk rating"
    if kind == "exact":
        return f"this exact request again{at}"
    if kind == "ceiling":
        lvl = level if level in risk_mod.LEVELS else "high"
        what = FAMILY_LABEL.get(family_name, family_name)
        return f"{what} with {cred}{at} rated {lvl} or lower"
    kinds = ", ".join(FAMILY_LABEL[f] for f in any_families(is_ssh_key, target))
    if kind == RISK:
        lvl = level if level in risk_mod.LEVELS else "high"
        return f"anything with {cred}{at} rated {lvl} or lower: {kinds}"
    return f"everything with {cred}{at}, whatever its risk rating: {kinds}"


def confirm_text(kind, label, minutes, hidden_scripts=False, family_name=None):
    """The second tap's question for kinds that need one (`any`, and the old `host`), else None. `minutes` None:
    an Always."""
    if minutes is None and kind == "any":
        return (f"Always approve {label}? Every matching request from this machine is approved without asking, "
                "whatever its risk rating, until you revoke it. What it changes stays.")
    when = f"{minutes} minutes" if isinstance(minutes, int) else str(minutes)
    if kind == HOST:
        if family_name == "ssh_sign":
            return (f"Approve {label} for {when}? Every login this machine asks for there is signed without asking "
                    "until then. Each is still recorded in the audit log, and what a login does stays after the "
                    "grant ends.")
        return (f"Approve {label} for {when}? Every command this machine sends there runs without asking until "
                "then, even one rated high. Each is still recorded in the audit log with its full command, and "
                "what it changes stays after the grant ends.")
    if kind != "any":
        return None
    extra = " This includes commands whose script the broker cannot read." if hidden_scripts else ""
    return (f"Approve {label} for {when}? Every matching request from this machine is approved without "
            f"asking until then, whatever its risk rating. What it changes stays after the grant ends.{extra}")


def exec_target(spec):
    """(pinned host key fingerprint, account) of a remote command on a pinned host, or None."""
    sp = spec or {}
    if sp.get("probe") != "ready" or sp.get("host_state") or not sp.get("host_fp"):
        return None
    return (sp["host_fp"], str(sp.get("user") or ""))


def env_hidden(spec):
    sp = spec or {}
    return scripts_mod.script_not_visible(sp.get("argv"), sp.get("scripts"), sp.get("cwd"))


def where_label(target, names_for_fp=None):
    """'ryan@nas.lan' for a target, using a known name for the host key when there is one."""
    if not target:
        return None
    fp, account = target
    names = (names_for_fp or {}).get(fp) or []
    host = names[0] if names else (fp[:19] + "…" if len(fp) > 20 else fp)
    return f"{account}@{host}"

