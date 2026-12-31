"""The server directory: names for SSH servers, keyed by host key fingerprint (design: approval-options.md, section 8).

A broker-wide table of LABELS. It decides nothing: no rule, grant, `allowed_hosts` entry, exec pin or SSH host rule
reads it. It only changes what an approval card, a notification and the history say about which server a login or a
remote command is for. The per-key `ssh_hosts.known_hosts` lines stay the authority (they are the "pinned" names).

Stored in `servers.json` beside the audit log (atomic write, mode 0600). Losing the file loses labels only, never
access. On first start (no file) it is seeded from every SSH key's known_hosts lines.

Name resolution for a request, strongest first: pinned (a known_hosts line on THIS key gives the verified
fingerprint) > saved (this directory) > suggested (a name the client sent, never verified) > none.

Only an approver on the dashboard or the approval link page writes it (with a tick: "I compared the fingerprint"),
and an approver app's full view only moves a name with a host key it replaces;
the agent API has no write path, and nothing here is in list, which, status or the agent audit view.
"""
import ipaddress
import json
import os
import re
import threading

MAX_NAMES = 10              # names per host key
MAX_ADDRESSES = 10          # addresses per host key
MAX_ENTRIES = 2000          # host keys in the file
MAX_NAME_LEN = 253
_FP_RE = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")
_NAME_RE = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")
_KEYTYPE_RE = re.compile(r"[a-z0-9@.-]{1,64}")
CHANNELS = ("dashboard", "link", "app")     # where a name may be saved: a signed-in human, never a notification button
#                                              or a token channel ("app": the approver apps, behind their OIDC sign-in,
#                                              which only move a name with a replaced host key)
ACTIONS = ("save", "add", "replace")


def is_ip(name):
    try:
        ipaddress.ip_address(name)
        return True
    except ValueError:
        return False


def clean_name(name):
    """A name fit to save, lower case: ASCII host characters (letters, digits, `.`, `-`) or an IP literal (`:`
    only there). Anything else (Unicode, spaces, `_`, wildcards, a port) -> None: it cannot be saved."""
    if not isinstance(name, str):
        return None
    n = name.strip().lower()
    if not n or len(n) > MAX_NAME_LEN or any(ord(c) > 126 or ord(c) < 33 for c in n):
        return None
    if n.startswith("[") and n.endswith("]"):
        n = n[1:-1]
    if is_ip(n):
        return str(ipaddress.ip_address(n))     # canonical form: one spelling per address
    if ".." in n or not _NAME_RE.fullmatch(n):
        return None
    return n


def shown(text, limit=120):
    """Any text a client sent, made safe to show: non-ASCII and control characters as <U+XXXX>, capped."""
    out = "".join(c if 32 <= ord(c) < 127 else f"<U+{ord(c):04X}>" for c in str(text or "")[:limit])
    return out + ("..." if len(str(text or "")) > limit else "")


def dest_host(dest):
    """The host part of a destination a client sent (`user@host:port`, `host`, `[v6]:port`, `user@host`)."""
    if not isinstance(dest, str):
        return ""
    d = dest.strip().rsplit("@", 1)[-1]
    if d.startswith("[") and "]" in d:
        return d[1:d.index("]")]
    if d.count(":") == 1:
        d = d.split(":", 1)[0]
    return d


def _valid_fp(fp):
    return isinstance(fp, str) and bool(_FP_RE.fullmatch(fp))


class ServerDir:
    """{fingerprint: entry}; every method is thread safe. `log(event, **fields)` writes the audit log."""

    def __init__(self, path, log, clock):
        self._path, self._log, self._clock = path, log, clock
        self._lock = threading.Lock()
        self._by_fp = {}
        self.loaded = False

    # -- persistence ---------------------------------------------------------
    def load(self, seed=None):
        """Read servers.json. No file: seed from `seed()` -> {fingerprint: [names]} (every key's known_hosts) and
        write it. A corrupt file is audited and ignored (labels only; nothing else depends on it)."""
        with self._lock:
            self._by_fp = {}
            raw = None
            if self._path and os.path.exists(self._path):
                try:
                    with open(self._path, encoding="utf-8") as f:
                        raw = json.load(f)
                    if not isinstance(raw, dict) or not isinstance(raw.get("servers"), dict):
                        raise ValueError("not a servers file")
                except (OSError, ValueError) as e:
                    self._log("servers_file_corrupt", warning="server names were not loaded (labels only)",
                              error=str(e)[:120])
                    self.loaded = True
                    return
                for fp, e in list(raw["servers"].items())[:MAX_ENTRIES]:
                    ent = self._parse(fp, e)
                    if ent is None:
                        self._log("servers_file_corrupt", warning="skipped a malformed server entry")
                        continue
                    self._by_fp[fp] = ent
            elif seed is not None:
                now = self._clock()
                for fp, names in (seed() or {}).items():
                    names = [n for n in (clean_name(x) for x in names or []) if n]
                    if not _valid_fp(fp) or not names or len(self._by_fp) >= MAX_ENTRIES:
                        continue
                    self._by_fp[fp] = self._new(fp, None, now, source="known_hosts")
                    self._by_fp[fp]["names"] = list(dict.fromkeys(names))[:MAX_NAMES]
                if self._by_fp:
                    self._log("servers_seeded", servers=len(self._by_fp))
                self._save_locked()
            self.loaded = True

    @staticmethod
    def _new(fp, key_type, now, source):
        return {"names": [], "addresses": [], "key_type": key_type, "source": source, "confirmed_by": None,
                "confirmed_at": None, "channel": None, "first_seen": now, "replaced_by": None}

    @staticmethod
    def _parse(fp, e):
        if not _valid_fp(fp) or not isinstance(e, dict):
            return None
        names = e.get("names") or []
        addrs = e.get("addresses") or []
        if not isinstance(names, list) or not isinstance(addrs, list):
            return None
        names = [n for n in (clean_name(x) for x in names) if n][:MAX_NAMES]
        out_addrs = []
        for a in addrs[:MAX_ADDRESSES]:
            if isinstance(a, dict) and clean_name(a.get("address")) and is_ip(clean_name(a["address"])):
                out_addrs.append({"address": clean_name(a["address"]),
                                  "from": "observed" if a.get("from") == "observed" else "suggested"})
        kt = e.get("key_type")
        rb = e.get("replaced_by")

        def num(v):
            return v if isinstance(v, (int, float)) and not isinstance(v, bool) else None
        return {"names": list(dict.fromkeys(names)), "addresses": out_addrs,
                "key_type": kt if isinstance(kt, str) and _KEYTYPE_RE.fullmatch(kt) else None,
                "source": e.get("source") if e.get("source") in ("known_hosts", "approver", "exec") else "approver",
                "confirmed_by": str(e["confirmed_by"])[:120] if e.get("confirmed_by") else None,
                "confirmed_at": num(e.get("confirmed_at")),
                "channel": e.get("channel") if e.get("channel") in CHANNELS else None,
                "first_seen": num(e.get("first_seen")),
                "replaced_by": rb if _valid_fp(rb) else None}

    def _save_locked(self):
        if not self._path:
            return
        data = {"version": 1, "servers": {fp: self._by_fp[fp] for fp in sorted(self._by_fp)}}
        tmp = f"{self._path}.tmp"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(data, f, indent=1)
            os.replace(tmp, self._path)
        except OSError as e:
            self._log("servers_file_write_failed", warning="server names are kept in memory only",
                      error=str(e)[:120])

    # -- reading -------------------------------------------------------------
    def names(self, fp):
        with self._lock:
            e = self._by_fp.get(fp)
            return list(e["names"]) if e else []

    def entry(self, fp):
        with self._lock:
            e = self._by_fp.get(fp)
            return json.loads(json.dumps(e)) if e else None

    def keys_for(self, name):
        """Fingerprints that have `name` saved (a name on several keys is allowed, and flagged)."""
        n = clean_name(name)
        with self._lock:
            return sorted(fp for fp, e in self._by_fp.items() if n and n in e["names"])

    def entries(self):
        with self._lock:
            return [(fp, json.loads(json.dumps(e))) for fp, e in sorted(
                self._by_fp.items(), key=lambda kv: ((kv[1]["names"] or ["~"])[0], kv[0]))]

    # -- writing (approver actions only) ---------------------------------------
    def save(self, fp, name, user, channel, key_type=None, address=None, address_from="suggested",
             source="approver", request_id=None):
        """Add `name` to the entry for `fp` (made if missing). -> "saved" (a new entry), "added" (another name on
        an entry), "exists", or None when refused (bad name or fingerprint, a full entry, the wrong channel)."""
        n = clean_name(name)
        if not n or not _valid_fp(fp) or (source == "approver" and channel not in CHANNELS):
            return None
        with self._lock:
            out = self._save_name_locked(fp, n, user, channel, key_type, address, address_from, source)
            if out is None or out[0] == "exists":
                return None if out is None else "exists"
            created, others = out
            self._save_locked()
        self._log("server_name_saved" if created else "server_name_added", host_fp=fp, server_name=n,
                  user=user, channel=channel, request_id=request_id, also_saved_for=others or None, source=source)
        return "saved" if created else "added"

    def _save_name_locked(self, fp, n, user, channel, key_type, address, address_from, source):
        """save()'s change in memory, under the lock: -> (created, other fps with the name), ("exists", None), or
        None when refused before anything changed. The caller writes the file."""
        e = self._by_fp.get(fp)
        created = e is None
        if created:
            if len(self._by_fp) >= MAX_ENTRIES:
                return None
            e = self._new(fp, key_type, self._clock(), source)
        if n in e["names"]:
            return "exists", None
        if len(e["names"]) >= MAX_NAMES:
            return None
        e["names"].append(n)
        if key_type and not e["key_type"] and _KEYTYPE_RE.fullmatch(key_type):
            e["key_type"] = key_type
        a = clean_name(address) if address else None
        if a and is_ip(a) and a not in {x["address"] for x in e["addresses"]} and \
                len(e["addresses"]) < MAX_ADDRESSES:
            e["addresses"].append({"address": a, "from": "observed" if address_from == "observed" else "suggested"})
        e.update(confirmed_by=str(user)[:120], confirmed_at=self._clock(), channel=channel
                 if channel in CHANNELS else None, replaced_by=None)
        self._by_fp[fp] = e
        return created, sorted(k for k, v in self._by_fp.items() if k != fp and n in v["names"])

    def replace(self, name, fp, user, channel, key_type=None, request_id=None, address=None,
                address_from="suggested"):
        """"This is nas.lan now (rekeyed)": move `name` from every other key to `fp`; an old entry left without a
        name is marked replaced_by. -> the old fingerprints, or None when refused."""
        n = clean_name(name)
        if not n or not _valid_fp(fp) or channel not in CHANNELS:
            return None
        with self._lock:        # one lock for the move and the write: the file never holds half of it (review S8)
            old = sorted(k for k, v in self._by_fp.items() if k != fp and n in v["names"])
            target = self._by_fp.get(fp)
            if not old or (target is not None and len(target["names"]) >= MAX_NAMES) or (
                    target is None and len(self._by_fp) >= MAX_ENTRIES):
                return None     # refused before anything moves
            for k in old:
                self._by_fp[k]["names"].remove(n)
                if not self._by_fp[k]["names"]:
                    self._by_fp[k]["replaced_by"] = fp
            created = self._save_name_locked(fp, n, user, channel, key_type, address, address_from, "approver")[0]
            self._save_locked()
        if created != "exists":
            self._log("server_name_saved" if created else "server_name_added", host_fp=fp, server_name=n,
                      user=user, channel=channel, request_id=request_id, also_saved_for=None, source="approver")
        self._log("server_name_replaced", host_fp=fp, server_name=n, old_fps=old, user=user, channel=channel,
                  request_id=request_id)
        return old

    def remove(self, fp, name, user, channel="dashboard"):
        """Remove one name (the Policies tab "Servers" table); an entry with no name left is dropped."""
        n = clean_name(name)
        with self._lock:
            e = self._by_fp.get(fp)
            if not e or not n or n not in e["names"]:
                return False
            e["names"].remove(n)
            if not e["names"]:
                del self._by_fp[fp]
            self._save_locked()
        self._log("server_name_removed", host_fp=fp, server_name=n, user=user, channel=channel)
        return True


# -- what a card says about the server ------------------------------------------------------------------------
def resolve(host, store, suggestion=None, pinned_fps=None):
    """Naming for one server on a card. `host` is the request's spec["host"] (an ssh_sign host dict: `fp`, `type`,
    `names` = pinned on this key, `hops`), `suggestion` the destination the client sent (or None).

    -> {"pinned": [...], "saved": [...], "suggested": name|None, "unreadable": text|None, "mismatch": [fp, ...],
        "offer": "save"|"add"|"replace"|None, "also_saved": [fp, ...], "pinned_mismatch": [fp, ...]}. `pinned_fps`
    (name -> [fp]) reads every key's known hosts: a suggestion pinned there for another key is a mismatch that no
    label can move (review M5). Nothing here is trusted for any decision."""
    host = host or {}
    fp = host.get("fp")
    pinned = list(host.get("names") or []) if fp else []
    saved = store.names(fp) if fp and store else []
    raw = dest_host(suggestion) if suggestion else ""
    sugg = clean_name(raw) if raw else None
    out = {"pinned": pinned, "saved": saved, "suggested": sugg, "unreadable": shown(raw) if raw and not sugg else None,
           "mismatch": [], "offer": None, "also_saved": [], "pinned_mismatch": []}
    if not fp or not store:
        return out          # no verified server: a suggestion is only ever shown as unverified, and nothing is offered
    known = set(pinned) | set(saved)
    for n in saved:
        out["also_saved"] += [k for k in store.keys_for(n) if k != fp and k not in out["also_saved"]]
    if sugg and sugg not in known:
        pins = sorted({k for k in (pinned_fps(sugg) if pinned_fps else []) if k != fp})
        out["pinned_mismatch"] = pins
        out["mismatch"] = sorted({k for k in store.keys_for(sugg) if k != fp} | set(pins))
        # a forwarded login: the suggestion belongs to the last hop only, and a broken chain gets nothing; a name a
        # key pins to another host key is never offered (only that key's known hosts can change it)
        if not (host.get("chain_mismatch") or host.get("bind_invalid") or pins):
            out["offer"] = "replace" if out["mismatch"] else ("add" if known else "save")
    return out


def shown_names(naming):
    """The names a card shows plainly for a verified server: pinned, else saved."""
    return naming["pinned"] or naming["saved"]
