"""Replay an audit log through the approval-options matcher (design: docs/proposals/approval-options.md, step 0).

    python tools/replay_approval_options.py AUDIT.jsonl [--since 2026-12-01] [--until 2026-12-15] [--json]

For every request that reached a human (it has a `notified` or a human `decided` event), in time order, it asks:
had the approver chosen option K for D minutes on the first prompt of a burst, would this prompt have been
covered by a grant made on an earlier prompt? It reports, per option and duration, how many prompts would
still have reached the phone and how many would have been covered, overall and per mode.

The simulation is an estimate from what the audit log records, not the broker's own matcher:
  * a grant is made only from a prompt that was approved, and covers later prompts from the same client for the
    same credential set until its deadline;
  * option 2 (exact) compares what the log keeps: http method + url (no body or headers: the log has neither,
    so this over-counts option 2 for calls that differ only in their body), env argv + script hashes, exec
    host/port/account + command words or script digest, ssh host key + claimed destination, session manifest,
    ws message type + hash prefix;
  * option 3 (ceiling) covers a later prompt in the same mode family rated at or below the grant's rating
    (a missing rating counts as high);
  * option 4 (any) covers every family for the credential set (as decided), pinned to the exec host/port/account
    or ssh host key when the grant was made on one; an ssh grant with no host key covers ssh_sign only.
Exec targets are compared by host name here (the log does not record the pinned host key for a pinned host).

Reads only the file it is given; prints counts, never any request content.
"""
import argparse
import calendar
import collections
import json
import sys
import time

LEVELS = ("low", "medium", "high")
DURATIONS = (5, 15, 30, 60)
KINDS = ("once", "exact", "ceiling", "any")
NEVER = ("store", "sudo", "credential", "guidance", "rules", "plan", "session_close")
FAMILY = {"http": "http", "env": "env", "exec": "exec", "ssh_sign": "ssh_sign", "ws_message": "ws_message"}


def family(rec):
    mode = rec.get("mode")
    if mode == "session":
        return "ws_session" if rec.get("kind") == "ws" else "http_session"
    return FAMILY.get(mode)


def rank(level):
    return LEVELS.index(level) if level in LEVELS else LEVELS.index("high")


def target(rec):
    """What an exec or ssh grant is pinned to, or None."""
    if rec.get("mode") == "exec":
        return ("exec", str(rec.get("host") or "").lower(), int(rec.get("port") or 22), rec.get("account") or "")
    if rec.get("mode") == "ssh_sign" and rec.get("host_fp"):
        return ("ssh", rec["host_fp"])
    return None


def fingerprint(rec):
    """Option 2's 'this request', from the fields the audit log keeps."""
    mode = rec.get("mode")
    if mode == "http":
        return ("http", rec.get("method"), rec.get("url"))
    if mode == "env":
        return ("env", tuple(rec.get("argv") or ()), tuple(rec.get("script_sha256") or ()))
    if mode == "exec":
        return ("exec", target(rec), tuple(rec.get("argv") or ()), rec.get("script_digest"), rec.get("interpreter"))
    if mode == "ssh_sign":
        return ("ssh", rec.get("host_fp"), rec.get("claimed_dest")) if rec.get("host_fp") else None
    if mode == "session":
        return ("session", rec.get("kind") or "http", tuple(sorted(rec.get("hosts") or ())),
                tuple(sorted(rec.get("methods") or ())))
    if mode == "ws_message":
        return ("ws_message", rec.get("message_type"), rec.get("message_sha256"))
    return None


def grantable(rec, kind):
    """Whether a grant of `kind` could be made from this prompt (the design's section 3.4, as far as the log shows)."""
    mode = rec.get("mode")
    if kind == "once" or mode in NEVER or family(rec) is None or rec.get("store_as"):
        return False
    if mode == "exec" and rec.get("host_state"):
        return False                    # an unpinned or changed host: a trust decision, never a grant
    if kind == "exact":
        return fingerprint(rec) is not None
    if kind == "ceiling":
        if mode in ("ssh_sign", "session", "ws_message"):
            return False
        if mode == "env" and rec.get("script_markers"):
            return False                # a hidden script is never under a ceiling
        return True
    return True


def covers(grant, rec):
    if rec["names_key"] != grant["names_key"] or rec.get("client_id") != grant["client"]:
        return False
    if rec.get("mode") in NEVER or rec.get("store_as") or (rec.get("mode") == "exec" and rec.get("host_state")):
        return False
    kind = grant["kind"]
    if kind == "exact":
        return fingerprint(rec) == grant["fp"]
    fam = family(rec)
    if kind == "ceiling":
        if fam != grant["family"] or (rec.get("mode") == "env" and rec.get("script_markers")):
            return False
        if grant["target"] is not None and target(rec) != grant["target"]:
            return False
        return rank(rec.get("risk")) <= rank(grant["max_risk"])
    # any: every family, but an exec / ssh request needs the grant's target
    if rec.get("mode") in ("exec", "ssh_sign"):
        t = grant["target"]
        if t is None:
            return rec.get("mode") == "ssh_sign" and grant["family"] == "ssh_sign"
        # the log has no host key for a pinned exec host, so exec and ssh targets never match each other here
        return target(rec) == t
    return True


def load(path, since=None, until=None):
    """Prompted requests in time order: dicts with the merged request fields plus `ts` and `approved`."""
    reqs, order, prompted, decided = {}, [], set(), {}
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            rid, name = ev.get("id"), ev.get("event")
            if not rid or not isinstance(rid, str):
                continue
            ts = ev.get("ts")
            if (since is not None and isinstance(ts, (int, float)) and ts < since) or (
                    until is not None and isinstance(ts, (int, float)) and ts >= until):
                continue
            if name in ("requested", "assessed"):
                r = reqs.get(rid)
                if r is None:
                    r = reqs[rid] = {"ts": ts}
                    order.append(rid)
                for k, v in ev.items():
                    if k not in ("seq", "prev", "event", "time") and v is not None:
                        r.setdefault(k, v)
                if name == "assessed" and ev.get("risk"):
                    r["risk"] = ev["risk"]
            elif name == "notified":
                prompted.add(rid)
            elif name == "decided" and ev.get("via", "user") == "user":
                prompted.add(rid)
                decided[rid] = ev.get("decision")
    out = []
    for rid in order:
        if rid not in prompted:
            continue
        r = reqs[rid]
        r["id"] = rid
        r["names_key"] = tuple(sorted(r.get("names") or ()))
        r["approved"] = decided.get(rid) == "approve"
        out.append(r)
    out.sort(key=lambda r: r.get("ts") or 0)
    return out


def simulate(prompts, kind, minutes):
    """(still_prompted, covered, per-mode Counter of still prompted, per-mode Counter of covered)."""
    grants, still, cov = [], collections.Counter(), collections.Counter()
    for r in prompts:
        now = r.get("ts") or 0
        grants = [g for g in grants if g["expires"] > now]
        if kind != "once" and any(covers(g, r) for g in grants):
            cov[r.get("mode")] += 1
            continue
        still[r.get("mode")] += 1
        if r["approved"] and grantable(r, kind):
            grants.append({"kind": kind, "names_key": r["names_key"], "client": r.get("client_id"),
                           "family": family(r), "target": target(r), "fp": fingerprint(r),
                           "max_risk": r.get("risk") if r.get("risk") in LEVELS else "high",
                           "expires": now + minutes * 60})
    return sum(still.values()), sum(cov.values()), still, cov


def report(prompts, as_json=False):
    rows = []
    for kind in KINDS:
        for minutes in (DURATIONS if kind != "once" else (0,)):
            s, c, by_s, by_c = simulate(prompts, kind, minutes)
            rows.append({"option": kind, "minutes": minutes, "prompts": s, "covered": c,
                         "prompts_by_mode": dict(by_s), "covered_by_mode": dict(by_c)})
    if as_json:
        return json.dumps({"prompted_requests": len(prompts), "rows": rows}, indent=1, sort_keys=True)
    lines = [f"prompted requests in the log: {len(prompts)}", "",
             f"{'option':<10}{'minutes':>8}{'prompts':>10}{'covered':>10}   covered by mode"]
    for row in rows:
        by = ", ".join(f"{m}:{n}" for m, n in sorted(row["covered_by_mode"].items()))
        lines.append(f"{row['option']:<10}{row['minutes']:>8}{row['prompts']:>10}{row['covered']:>10}   {by}")
    return "\n".join(lines)


def _day(text):
    return calendar.timegm(time.strptime(text, "%Y-%m-%d")) if text else None


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("audit")
    ap.add_argument("--since", help="YYYY-MM-DD (UTC), inclusive")
    ap.add_argument("--until", help="YYYY-MM-DD (UTC), exclusive")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    prompts = load(a.audit, _day(a.since), _day(a.until))
    print(report(prompts, a.json))
    return 0


if __name__ == "__main__":
    sys.exit(main())
