"""The machine directory: friendly names for the machines behind IP addresses, host names and SSH host keys.

An approver mostly sees addresses ("Log in to 10.0.1.175 as ryan") and cannot tell which machine that is. This table
maps addresses (IP literals or host names) and, where known, SSH host key fingerprints to one NAME per machine, so a
card, a notification and the history can say "frigate-server-v2 (10.0.1.175)".

Like the server directory (serverdir.py) it is a table of LABELS and decides nothing: no rule, grant, pin,
`allowed_hosts` entry or destination check reads it. Losing the file loses labels only.

Stored in `machines.json` beside the audit log (atomic write, mode 0600). Every change is audited.

Who may write:
  * the approver, on the dashboard (Policies > Machines: add, edit, remove, import JSON) and through the approver API
    (the iPhone, Mac and Linux apps);
  * an agent may only PROPOSE names (`asb hosts import`, `asb hosts set`): a proposal is staged here and applies
    only when the approver applies it on the Policies page. A name is shown next to an approval decision, so a
    client must never be able to set one on its own.

Lookup, strongest first: a host key fingerprint listed on a machine, then an address listed on a machine.
"""
import ipaddress
import json
import os
import re
import secrets
import socket
import threading

MAX_MACHINES = 2000
MAX_ADDRESSES = 32          # per machine
MAX_FINGERPRINTS = 8        # per machine
MAX_NOTE = 200
MAX_STAGED = 5              # pending agent proposals
MAX_IMPORT = 2000           # entries in one import
_NAME_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._ -]{0,62}[A-Za-z0-9])?")
_HOST_RE = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?")
_FP_RE = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")
SOURCES = ("approver", "import", "proposal")
CHANNELS = ("dashboard", "app")
RDNS_TTL = 3600.0
RDNS_TIMEOUT = 2.0
RDNS_MAX = 512


def clean_name(name):
    """A machine name fit to save: ASCII letters, digits, `.`, `_`, `-` and single spaces, 1-64 characters, starting
    and ending with a letter or digit. Anything else -> None. Case is kept (it is a display name)."""
    if not isinstance(name, str):
        return None
    n = " ".join(name.split())
    if not n or len(n) > 64 or not _NAME_RE.fullmatch(n):
        return None
    return n


def clean_address(addr):
    """An address fit to save, canonical: an IP literal (one spelling per address) or a lower-case host name.
    A port, user, wildcard, URL or anything non-ASCII -> None."""
    if not isinstance(addr, str):
        return None
    a = addr.strip().lower()
    if a.startswith("[") and a.endswith("]"):
        a = a[1:-1]
    try:
        return str(ipaddress.ip_address(a))
    except ValueError:
        pass
    if not a or len(a) > 253 or ".." in a or not _HOST_RE.fullmatch(a):
        return None
    return a


def clean_fp(fp):
    return fp if isinstance(fp, str) and _FP_RE.fullmatch(fp) else None


def is_ip(addr):
    try:
        ipaddress.ip_address(addr)
        return True
    except (ValueError, TypeError):
        return False


def parse_entries(raw):
    """A JSON import -> (entries, problems). Accepted shapes: a list of entries, or {"machines": [...]}; an entry is
    {"name": str, "addresses": [str], "fingerprints": [str]?, "note": str?} ("address"/"ip"/"host" are accepted for
    a single address). Bad entries are skipped and described in `problems` (never echoed in full)."""
    if isinstance(raw, dict) and isinstance(raw.get("machines"), list):
        raw = raw["machines"]
    if not isinstance(raw, list):
        return [], ["expected a JSON list of machines, or {\"machines\": [...]}"]
    out, problems = [], []
    for i, e in enumerate(raw[:MAX_IMPORT + 1]):
        if i >= MAX_IMPORT:
            problems.append(f"only the first {MAX_IMPORT} entries are read")
            break
        if not isinstance(e, dict):
            problems.append(f"entry {i + 1}: not an object")
            continue
        name = clean_name(e.get("name"))
        if not name:
            problems.append(f"entry {i + 1}: missing or invalid name")
            continue
        addrs = e.get("addresses")
        if addrs is None:
            addrs = [e[k] for k in ("address", "ip", "host", "hostname") if isinstance(e.get(k), str)]
        if not isinstance(addrs, list):
            problems.append(f"entry {i + 1} ({name}): addresses must be a list")
            continue
        good = []
        for a in addrs[:MAX_ADDRESSES]:
            c = clean_address(a)
            if c is None:
                problems.append(f"entry {i + 1} ({name}): skipped an invalid address")
            elif c not in good:
                good.append(c)
        fps = e.get("fingerprints") or []
        fps = [f for f in (clean_fp(x) for x in (fps if isinstance(fps, list) else [])) if f][:MAX_FINGERPRINTS]
        note = e.get("note")
        note = " ".join(note.split())[:MAX_NOTE] if isinstance(note, str) and note.isprintable() else None
        if not good and not fps:
            problems.append(f"entry {i + 1} ({name}): no valid address or fingerprint")
            continue
        out.append({"name": name, "addresses": good, "fingerprints": list(dict.fromkeys(fps)), "note": note or None})
    return out, problems


class MachineDir:
    """{name: entry}. Every method is thread safe. `log(event, **fields)` writes the audit log; `clock()` is now."""

    def __init__(self, path, log, clock, resolver=None):
        self._path, self._log, self._clock = path, log, clock
        self._lock = threading.Lock()
        self._by_name = {}          # key: name.lower()
        self._by_addr = {}          # address -> key
        self._by_fp = {}            # fingerprint -> key
        self._staged = []
        self._resolver = resolver if resolver is not None else _reverse_dns
        self._rdns = {}             # ip -> (expires_at, name|None); "pending" while a lookup runs
        self._rdns_lock = threading.Lock()
        self.loaded = False

    # -- persistence ---------------------------------------------------------
    def load(self):
        with self._lock:
            self._by_name, self._staged = {}, []
            if self._path and os.path.exists(self._path):
                try:
                    with open(self._path, encoding="utf-8") as f:
                        raw = json.load(f)
                    if not isinstance(raw, dict) or not isinstance(raw.get("machines"), list):
                        raise ValueError("not a machines file")
                except (OSError, ValueError) as e:
                    self._log("machines_file_corrupt", warning="machine names were not loaded (labels only)",
                              error=str(e)[:120])
                    self._reindex()
                    self.loaded = True
                    return
                entries, _ = parse_entries(raw["machines"][:MAX_MACHINES])
                meta = {(m.get("name") or "").lower(): m for m in raw["machines"] if isinstance(m, dict)}
                for e in entries:
                    m = meta.get(e["name"].lower(), {})
                    e.update(source=m.get("source") if m.get("source") in SOURCES else "approver",
                             updated_by=str(m["updated_by"])[:120] if m.get("updated_by") else None,
                             updated_at=m.get("updated_at") if isinstance(m.get("updated_at"), (int, float)) else None)
                    self._by_name.setdefault(e["name"].lower(), e)
                for s in (raw.get("staged") or [])[:MAX_STAGED]:
                    if isinstance(s, dict) and isinstance(s.get("id"), str):
                        ents, _ = parse_entries(s.get("entries") or [])
                        if ents:
                            self._staged.append({"id": s["id"][:32], "client": str(s.get("client") or "?")[:120],
                                                 "at": s.get("at") if isinstance(s.get("at"), (int, float)) else None,
                                                 "label": str(s.get("label") or "")[:120] or None, "entries": ents})
            self._reindex()
            self.loaded = True

    def _reindex(self):
        self._by_addr, self._by_fp = {}, {}
        for k, e in self._by_name.items():
            for a in e["addresses"]:
                self._by_addr.setdefault(a, k)
            for f in e["fingerprints"]:
                self._by_fp.setdefault(f, k)

    def _save_locked(self):
        if not self._path:
            return
        data = {"version": 1,
                "machines": [self._by_name[k] for k in sorted(self._by_name)],
                "staged": self._staged}
        tmp = f"{self._path}.tmp"
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as f:
                json.dump(data, f, indent=1)
            os.replace(tmp, self._path)
        except OSError as e:
            self._log("machines_file_write_failed", warning="machine names are kept in memory only",
                      error=str(e)[:120])

    # -- reading -------------------------------------------------------------
    def name_for(self, address=None, fp=None):
        """The machine name for a host key fingerprint (first) or an address, or None. An address whose machine
        lists host keys is NOT named when `fp` is given and is none of them: that is a host-key mismatch
        (`mismatch`), never a name."""
        with self._lock:
            f = clean_fp(fp)
            if f and f in self._by_fp:
                return self._by_name[self._by_fp[f]]["name"]
            a = clean_address(address) if address else None
            if a and a in self._by_addr:
                e = self._by_name[self._by_addr[a]]
                if f and e["fingerprints"]:
                    return None
                return e["name"]
        return None

    def mismatch(self, address, fp):
        """{"name", "address", "listed": [fingerprints], "presented": fp} when `address` belongs to a machine that
        lists host keys and the key presented (`fp`) is none of them and names no machine; else None."""
        f = clean_fp(fp)
        a = clean_address(address) if address else None
        if not f or not a:
            return None
        with self._lock:
            if f in self._by_fp or a not in self._by_addr:
                return None
            e = self._by_name[self._by_addr[a]]
            if not e["fingerprints"]:
                return None
            return {"name": e["name"], "address": a, "listed": list(e["fingerprints"]), "presented": f}

    def needs_key(self, address):
        """Whether `address` belongs to a machine that lists host keys (so it is named only once a key is seen)."""
        a = clean_address(address) if address else None
        with self._lock:
            return bool(a and a in self._by_addr and self._by_name[self._by_addr[a]]["fingerprints"])

    def first_name(self, addresses=(), fp=None):
        """The name for `fp`, else for the first of `addresses` that has one (never one whose listed keys differ
        from `fp`)."""
        n = self.name_for(fp=fp) if fp else None
        for a in addresses or ():
            if n:
                break
            n = self.name_for(address=a, fp=fp)
        return n

    def first_mismatch(self, addresses=(), fp=None):
        """`mismatch` for the first of `addresses` that has one."""
        for a in addresses or ():
            m = self.mismatch(a, fp)
            if m:
                return m
        return None

    def label(self, address, fp=None):
        """"name (address)" for a named machine, else the address as given."""
        n = self.name_for(address=address, fp=fp)
        return f"{n} ({address})" if n and n.lower() != str(address).lower() else str(address)

    def entries(self):
        with self._lock:
            return [json.loads(json.dumps(self._by_name[k])) for k in sorted(self._by_name)]

    def entry(self, name):
        with self._lock:
            e = self._by_name.get(str(name or "").lower())
            return json.loads(json.dumps(e)) if e else None

    def collides(self, host):
        """Would a reverse-DNS `host` read like one of the approver's names? It does when it contains a saved name or
        a listed host name anywhere ("pve2.lan.attacker.example", "my-nas.lan" next to a saved "pve2.lan" or "nas"):
        on a home LAN, DHCP puts client-chosen host names in DNS. Hiding it loses only a hint, so the test is broad."""
        h = str(host or "").lower()
        with self._lock:
            keys = list(self._by_name) + [a for a in self._by_addr if not is_ip(a)]
        return h in self._by_addr or any(k in h for k in keys if k)

    def staged(self):
        with self._lock:
            return json.loads(json.dumps(self._staged))

    def count(self):
        with self._lock:
            return len(self._by_name)

    # -- writing (the approver) ----------------------------------------------
    def set(self, name, addresses, fingerprints, note, user, channel, source="approver", replace_from=None):
        """Create or replace the machine `name` with exactly these addresses and fingerprints. An address or key
        listed on another machine moves here. `replace_from` renames an existing machine. -> (ok, message)."""
        n = clean_name(name)
        if not n:
            return False, "a machine name is 1-64 letters, digits, spaces, '.', '_' or '-'"
        addrs, bad = [], 0
        for a in (addresses or [])[:MAX_ADDRESSES]:
            c = clean_address(a)
            if c is None:
                bad += 1
            elif c not in addrs:
                addrs.append(c)
        fps = [f for f in (clean_fp(x) for x in (fingerprints or [])) if f][:MAX_FINGERPRINTS]
        if bad:
            return False, "an address is an IP address or a host name (no port, user or path)"
        if not addrs and not fps:
            return False, "give at least one address"
        note = " ".join(note.split())[:MAX_NOTE] if isinstance(note, str) and note.strip() else None
        with self._lock:
            key = n.lower()
            old_key = str(replace_from or "").lower() or None
            if old_key and old_key not in self._by_name:
                old_key = None
            if key not in self._by_name and key != old_key and len(self._by_name) >= MAX_MACHINES:
                return False, "the machine list is full"
            if old_key and old_key != key:
                self._by_name.pop(old_key, None)
            moved = self._take_locked(key, addrs, fps)
            before = self._by_name.get(key)
            self._by_name[key] = {"name": n, "addresses": addrs, "fingerprints": list(dict.fromkeys(fps)),
                                  "note": note, "source": source, "updated_by": str(user or "")[:120] or None,
                                  "updated_at": self._clock()}
            self._reindex()
            self._save_locked()
        self._log("machine_saved", machine=n, addresses=addrs, fingerprints=fps or None, user=user, channel=channel,
                  source=source, created=before is None, renamed_from=replace_from if old_key and old_key != key
                  else None, moved_from=moved or None)
        return True, "saved"

    def _take_locked(self, key, addrs, fps):
        """Remove `addrs` and `fps` from every other machine (an address names one machine); a machine left with
        nothing is dropped. -> the names they were taken from."""
        moved = []
        for k, e in list(self._by_name.items()):
            if k == key:
                continue
            a2 = [a for a in e["addresses"] if a not in addrs]
            f2 = [f for f in e["fingerprints"] if f not in fps]
            if len(a2) != len(e["addresses"]) or len(f2) != len(e["fingerprints"]):
                moved.append(e["name"])
                if not a2 and not f2:
                    del self._by_name[k]
                else:
                    e["addresses"], e["fingerprints"] = a2, f2
        return moved

    def add_address(self, name, address, user, channel):
        """"Name this machine": add one address to `name` (made if missing), keeping its other addresses."""
        a = clean_address(address)
        n = clean_name(name)
        if not a or not n:
            return False, "not a valid name or address"
        cur = self.entry(n)
        addrs = (cur["addresses"] if cur else []) + ([a] if not cur or a not in cur["addresses"] else [])
        return self.set(cur["name"] if cur else n, addrs, cur["fingerprints"] if cur else [],
                        cur["note"] if cur else None, user, channel)

    def remove(self, name, user, channel):
        with self._lock:
            e = self._by_name.pop(str(name or "").lower(), None)
            if e is None:
                return False
            self._reindex()
            self._save_locked()
        self._log("machine_removed", machine=e["name"], addresses=e["addresses"], user=user, channel=channel)
        return True

    def import_entries(self, entries, user, channel, source="import", label=None):
        """Merge `entries` (parse_entries output): a new name is added, an existing one gets these addresses and
        keys added to its own (and its note replaced when one is given). -> {"added", "updated", "unchanged"}."""
        added = updated = unchanged = 0
        with self._lock:
            for e in entries:
                key = e["name"].lower()
                cur = self._by_name.get(key)
                if cur is None and len(self._by_name) >= MAX_MACHINES:
                    break
                addrs = list(dict.fromkeys((cur["addresses"] if cur else []) + e["addresses"]))[:MAX_ADDRESSES]
                fps = list(dict.fromkeys((cur["fingerprints"] if cur else []) + e["fingerprints"]))[:MAX_FINGERPRINTS]
                note = e.get("note") or (cur["note"] if cur else None)
                if cur and addrs == cur["addresses"] and fps == cur["fingerprints"] and note == cur["note"]:
                    unchanged += 1
                    continue
                self._take_locked(key, addrs, fps)
                self._by_name[key] = {"name": cur["name"] if cur else e["name"], "addresses": addrs,
                                      "fingerprints": fps, "note": note, "source": source,
                                      "updated_by": str(user or "")[:120] or None, "updated_at": self._clock()}
                added, updated = (added + 1, updated) if cur is None else (added, updated + 1)
                self._reindex()
            self._save_locked()
        self._log("machines_imported", added=added, updated=updated, unchanged=unchanged, user=user,
                  channel=channel, source=source, label=label)
        return {"added": added, "updated": updated, "unchanged": unchanged}

    # -- agent proposals -------------------------------------------------------
    def stage(self, entries, client_name, label=None):
        """An agent's proposal: kept until the approver applies or discards it. -> its id, or None when full."""
        if not entries:
            return None
        with self._lock:
            if len(self._staged) >= MAX_STAGED:
                return None
            sid = secrets.token_urlsafe(9)
            self._staged.append({"id": sid, "client": str(client_name or "?")[:120], "at": self._clock(),
                                 "label": (" ".join(label.split())[:120] if isinstance(label, str) and label.strip()
                                           and label.isprintable() else None), "entries": entries})
            self._save_locked()
        self._log("machines_proposed", proposal=sid, entries=len(entries), client_name=client_name)
        return sid

    CHANGED = "changed"     # apply_staged: the list changed since the reviewed preview (nothing applied)

    def apply_staged(self, sid, user, channel="dashboard", expect=None):
        """Apply a proposal -> import_entries' counts, None when it is no longer waiting, or CHANGED when `expect`
        (the `preview_digest` the approver reviewed) no longer matches: what would be applied is not what was
        shown, so nothing is applied and the page shows it again."""
        with self._lock:
            s = next((x for x in self._staged if x["id"] == sid), None)
            if s is None:
                return None
            if expect is not None and expect != self.preview_digest(s["entries"], self._entries_locked()):
                return self.CHANGED
            self._staged.remove(s)
        out = self.import_entries(s["entries"], user, channel, source="proposal",
                                  label=f"proposal {sid} from {s['client']}")
        return out

    def discard_staged(self, sid, user, channel="dashboard"):
        with self._lock:
            s = next((x for x in self._staged if x["id"] == sid), None)
            if s is None:
                return False
            self._staged.remove(s)
            self._save_locked()
        self._log("machines_proposal_discarded", proposal=sid, client_name=s["client"], user=user, channel=channel)
        return True

    def _entries_locked(self):
        return [json.loads(json.dumps(self._by_name[k])) for k in sorted(self._by_name)]

    @staticmethod
    def preview_digest(entries, current):
        """A short hash of `preview(entries, current)`: sent with the Apply form, checked by apply_staged."""
        import hashlib
        raw = json.dumps(MachineDir.preview(entries, current), sort_keys=True, default=list)
        return hashlib.sha256(raw.encode()).hexdigest()[:32]

    @staticmethod
    def preview(entries, current):
        """For a proposal on the page: each entry as {"name", "addresses", "fingerprints", "note", "status":
        new|changed|same, "takes": [(address or key, from machine)], "adds": [address or key]}. `takes` lists what
        applying it would move away from another machine (an address names one machine), so a proposal cannot
        quietly re-label one; `adds` lists what it adds to a machine you already named (an agent's address or host
        key would then carry your name), so that is never quiet either."""
        cur = {e["name"].lower(): e for e in current}
        owner = {}
        for e in current:
            for x in e["addresses"] + e["fingerprints"]:
                owner[x] = e["name"]
        out = []
        for e in entries:
            c = cur.get(e["name"].lower())
            if c is None:
                st = "new"
            elif set(e["addresses"]) <= set(c["addresses"]) and set(e["fingerprints"]) <= set(c["fingerprints"]):
                st = "same"
            else:
                st = "changed"
            takes = [(x, owner[x]) for x in e["addresses"] + e["fingerprints"]
                     if x in owner and owner[x].lower() != e["name"].lower()]
            adds = ([x for x in e["addresses"] + e["fingerprints"] if x not in c["addresses"] + c["fingerprints"]]
                    if c is not None else [])
            out.append({"name": e["name"], "addresses": e["addresses"], "fingerprints": e["fingerprints"],
                        "note": e.get("note"), "status": st, "takes": takes, "adds": adds})
        return out

    # -- reverse DNS for unnamed addresses -------------------------------------
    def rdns(self, ip):
        """The cached reverse-DNS name of an IP literal, or None. A miss starts one background lookup (2 s cap) and
        returns None now: nothing waits on DNS. Labels only: a PTR record is whatever its zone's owner says."""
        if not is_ip(ip):
            return None
        now = self._clock()
        with self._rdns_lock:
            hit = self._rdns.get(ip)
            if hit is not None and (hit == "pending" or hit[0] > now):
                return None if hit == "pending" else hit[1]
            if len(self._rdns) >= RDNS_MAX:
                self._rdns.clear()
            self._rdns[ip] = "pending"
        threading.Thread(target=self._rdns_job, args=(ip,), daemon=True).start()
        return None

    def _rdns_job(self, ip):
        try:
            name = self._resolver(ip)
        except Exception:  # noqa: BLE001 -- a lookup that fails is a miss
            name = None
        name = clean_address(name) if name else None
        if name and is_ip(name):
            name = None
        if name and self._resolver is _reverse_dns and not _forward_confirms(name, ip):
            name = None         # forward-confirmed only: the PTR name must resolve back to this address
        with self._rdns_lock:
            self._rdns[ip] = (self._clock() + RDNS_TTL, name)


def _forward_confirms(name, ip):
    """Does `name` resolve to `ip`? (FCrDNS, with the same time limit.)"""
    box = {}

    def run():
        try:
            box["ips"] = {ipaddress.ip_address(a[4][0].split("%")[0]) for a in socket.getaddrinfo(name, None)}
        except (OSError, UnicodeError, ValueError):
            box["ips"] = set()
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(RDNS_TIMEOUT)
    try:
        return ipaddress.ip_address(ip) in box.get("ips", set())
    except ValueError:
        return False


def _reverse_dns(ip):
    """socket.gethostbyaddr with a hard time limit (it has none of its own)."""
    box = {}

    def run():
        try:
            box["name"] = socket.gethostbyaddr(ip)[0]
        except (OSError, UnicodeError):
            box["name"] = None
    t = threading.Thread(target=run, daemon=True)
    t.start()
    t.join(RDNS_TIMEOUT)
    return box.get("name")


_active = None      # the broker's store, for card code that has no broker handle (set by load)


def shown(address, fp=None):
    """describe() against the broker's store: what a card shows for one address."""
    return describe(_active, address, fp)


def peer_html(peer, name=None):
    """The card line for the machine a request came from: its name and address, or the address with its reverse DNS
    (set apart and marked unverified) and a "Name this machine" link. HTML; every part escaped."""
    import html
    if not peer:
        return ""
    d = {"name": name} if name else shown(peer)
    if d["name"]:
        return f"Connected from <b>{html.escape(d['name'])}</b> ({html.escape(str(peer))})"
    return f"Connected from {html.escape(str(peer))}{rdns_html(d.get('rdns'))} {name_link(peer)}"


def mismatch_text(m):
    """Plain text for a host-key mismatch (`MachineDir.mismatch`): the address, the listed name, both keys."""
    return (f"Host key does not match the machine list: {m['address']} is listed as {m['name']} with host key "
            f"{', '.join(m['listed'])}, but it presented {m['presented']}")


def mismatch_html(m):
    """The card's warning for a host-key mismatch, shown first: never the name as a plain fact."""
    import html
    if not m:
        return ""
    keys = ", ".join(f"<code class=fp>{html.escape(k)}</code>" for k in m["listed"])
    return (f"<div class=kmismatch role=alert><b>Host key does not match the machine list.</b> "
            f"{html.escape(m['address'])} is listed as <b>{html.escape(m['name'])}</b> with host key {keys}, "
            f"but it presented <code class=fp>{html.escape(m['presented'])}</code>. The name is not shown as this "
            f"machine's: treat it as an unknown server.</div>")


def rdns_html(rd):
    """A reverse-DNS name beside an unnamed address: small, muted, and said to be unverified (a PTR record is
    whatever its zone's owner says; it is never formatted like a name you saved)."""
    import html
    return (f" <small class=muted>(reverse DNS: {html.escape(rd)}, unverified)</small>" if rd else "")


def describe(store, address, fp=None):
    """How a card shows one address: {"address", "name", "rdns", "label"}. `label` (plain text) is "name (address)",
    or "address (reverse DNS: host, unverified)", or the address. A reverse-DNS name that matches a name or address
    in the machine list is not shown: it would read like one of yours."""
    name = store.name_for(address=address, fp=fp) if store else None
    rd = None if name or store is None else store.rdns(address)
    if rd and store.collides(rd):
        rd = None
    label = (f"{name} ({address})" if name and name.lower() != str(address).lower()
             else f"{address} (reverse DNS: {rd}, unverified)" if rd else str(address))
    return {"address": address, "name": name, "rdns": rd, "label": label}


def name_link(address, fp=None):
    """The card's "Name this machine" link: the Policies page's machine form, with the address filled in."""
    import html
    import urllib.parse
    q = {"machine_addr": address}
    if clean_fp(fp):
        q["machine_fp"] = fp
    return (f"<a class=namelink href='/policies?{html.escape(urllib.parse.urlencode(q), quote=True)}#machines'>"
            "Name this machine</a>")
