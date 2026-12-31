"""A change to how the broker checks a credential's server certificate (`asb update NAME --pin-from HOST`,
`--tls-fingerprint FP`, `--tls-verify ca`): the shared rules and the text every surface shows.

A credential's `tls_fingerprint` is a SET of sha256 pins (any host of the credential may present any of them); the
broker does not store which pin belongs to which host. A change therefore names the hosts it covers: the pins after a
change are the new ones only (every allowed host must then be covered), or, with `keep_old`, the old ones as well.

The change itself lives in a store request's `spec["tls_change"]`:

    {"mode": "pin" | "ca",
     "pins": [{"host": "h", "port": 443, "fp": "<64 hex>", "source": "read" | "agent", "check": "same" | <label>}],
     "keep_old": bool,
     "before": ["<64 hex>", ...], "verify_before": bool,     # what the credential had when asked
     "after": ["<64 hex>", ...],                              # [] for mode "ca"
     "hosts": ["h", ...]}                                     # its allowed hosts when asked (sorted, lower case)

`source` "read": the broker connected to the host and read the fingerprint itself (the agent supplied only the host).
"agent": the agent typed the fingerprint; `check` says whether the broker saw the host present it ("same") or could
not read the host (a fixed label from errclass). A typed fingerprint the host contradicts is refused, not shown.

Nothing here is agent prose: hosts are validated entries, fingerprints are 64 hex digits.
"""
import re

MAX_PINS = 20           # what a credential's metadata accepts (Broker._entry)
MAX_CHANGE = 10         # entries in one change
_FP_RE = re.compile(r"[0-9a-f]{64}")


def norm(one):
    """`sha256:AB:CD...` / `abcd...` -> 64 lower-case hex digits, or None when it is not a sha256 fingerprint."""
    if not isinstance(one, str):
        return None
    s = re.sub(r"^sha256:", "", one.strip(), flags=re.I).replace(":", "").lower()
    return s if _FP_RE.fullmatch(s) else None


def pin_list(raw):
    """A `tls_fingerprint` metadata value (None, one string or a list) -> sorted unique list of pins.
    ValueError (fixed text) when it is malformed. THE rule both the catalog and a pin change use."""
    if raw is None:
        return []
    items = raw if isinstance(raw, list) else [raw]
    if not 1 <= len(items) <= MAX_PINS:
        raise ValueError(f"tls_fingerprint must be one value or a list of up to {MAX_PINS}")
    out = []
    for one in items:
        n = norm(str(one))
        if n is None:
            raise ValueError("tls_fingerprint must be sha256:<64 hex digits>")
        out.append(n)
    return sorted(set(out))


def show(fp):
    """How a pin is written everywhere a person or an agent reads one."""
    return "sha256:" + fp


def shows(fps):
    return ", ".join(show(f) for f in fps) or "none"


def entry_text(p):
    """`host:port` as the change names it (port left out when it is 443)."""
    return p["host"] if p["port"] == 443 else f"{p['host']}:{p['port']}"


def what(name, tc):
    """The one-line text a notification and an app's `target` show (complete: credential, hosts, old, new)."""
    if tc["mode"] == "ca":
        return (f"stop pinning {name}'s TLS certificate and verify it with the normal certificate authorities "
                f"(pinned now: {shows(tc['before'])})")
    per = "; ".join(f"{entry_text(p)}: {show(p['fp'])} ({source_text(p)})" for p in tc["pins"])
    return (f"change the TLS pin of {name}: {per}; pinned now: {shows(tc['before'])}; "
            f"pinned after: {shows(tc['after'])}")


def source_text(p):
    if p["source"] == "read":
        return "read from the server by the broker"
    if p.get("check") == "same":
        return "given by the agent; the server presents it now"
    return f"given by the agent; NOT checked, the server could not be read ({p.get('check')})"


def headline(name, tc):
    """The prompt's code-built line (no fingerprint: those are on the card and in `target`)."""
    if tc["mode"] == "ca":
        return f"Stop pinning the TLS certificate of {name}"
    return f"Change the TLS pin of {name}"


def mismatch_text(fp):
    """What an agent reads when a pinned certificate no longer matches (appended to "release failed: tls")."""
    return f" (certificate changed; new fingerprint {show(fp)}; propose it with asb update NAME --pin-from HOST[:PORT])"
