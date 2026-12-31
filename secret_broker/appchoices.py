"""The choices the approval page used to be the only place for, offered to the approver apps (API level 5).

The web page is for typing a credential's value (or an OAuth sign-in); everything else a card offers can be chosen in
the apps' full view of a request (decided 2026-12-30). `view` is what a `/pending?api=5` row carries as `choices`
(only the keys that apply to the request); `decide_kwargs` turns a `/decide` body's `choices` into `decide_via`
arguments. `Broker.decide_via` checks every one again, exactly as it does for the page's form, so nothing here can
choose more than the page could.

- `exec_host` (a remote command on a host whose key is new or changed): `options` (`once`, and `remember` for a new
  host or port, or `replace` for a changed key, where the credential can store it; `not_offered` says why not) and
  `replace_confirm` (the second question before a pinned key is replaced; the app sends `confirm_replace: true`).
- `session_limits` (a session): the ranges the approver may shorten the limits to (`ttl_s` and `max_calls`, each
  `{"min", "max"}`; the request's own limits are the most).
- `plan_durations` (a plan): `[{"seconds", "label"}]`, the requested length first, then the standard shorter ones.
- `entries` (a guidance or policy proposal): `[{"index", "label"}]`; the app sends the indexes to apply as `apply`
  (at least one). The review's text shows each one in full, in this order. `apply_confirm` is the second question
  the app asks instead of the review's `confirm` when only some are picked (`confirmed: true` answers either).
- `rules_expiry` (a policy proposal): `[{"value", "label"}]`; `""` keeps the expiry each entry proposes, a number of
  days only shortens it.
"""
from . import approver_review as review_mod
from . import execmode as exec_mod
from . import execprobe as execprobe_mod
from . import plans as plans_mod
from . import rulesprop as rulesprop_mod
from . import sessions as sessions_mod

KEYS = frozenset({"exec_host", "confirm_replace", "session_limits", "plan_granted_s", "apply", "rules_expiry"})
LABEL_MAX = 160
MAX_APPLY = 1000

REPLACE_CONFIRM = ("I expect this server's key to have changed, and I want to replace the pinned key with the one "
                   "shown. Replace it and run this command?")


def _clean(s):
    """A label as the review and the approval page show agent-written text: every character but printable ASCII as
    `<U+XXXX>` (no look-alike letters, no invisible or right-to-left ones), capped."""
    s = review_mod.one_line(s or "")
    return s if len(s) <= LABEL_MAX else s[:LABEL_MAX - 1] + "…"


def _int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _exec_options(broker, req):
    sp = req.spec
    st = sp.get("host_state")
    if st not in exec_mod.HOST_STATES or sp.get("probe") != "ready":
        return None
    opts = [{"value": "once", "label": "Approve once"}]
    why = broker._exec_remember_why(req)
    if why is None and st == "changed":
        allowed = ((broker.cfg["secrets"].get(req.names[0]) or {}).get("ssh_hosts") or {}).get("allowed")
        if execprobe_mod.host_allowed(allowed, sp["host"]):
            opts.append({"value": "replace", "label": "Approve and replace the pinned key"})
        else:
            why = "the key no longer allows this host"
    elif why is None:
        same = [str(n) for n in sp.get("same_server") or []] if sp.get("same_server_pinned") else []
        opts.append({"value": "remember", "label": _clean(
            f"Approve and remember {sp['host']} as another name for {same[0]}" if same else "Approve and remember")})
    out = {"options": opts, "not_offered": why}
    if any(o["value"] == "replace" for o in opts):
        out["replace_confirm"] = REPLACE_CONFIRM
    return out


def _entry_label(ent):
    kind = ent.get("kind")
    if kind == "rule":
        return _clean(f"{ent['cred']} ({ent['mode']}): {ent['name']}")
    if kind == "readonly":
        return _clean(f"Read-only command: {ent['entry']}")
    return _clean(f"Guidance for {ent['name']}")


def view(broker, req):
    """The `choices` of a level-5 row: the keys that apply to `req` (module docstring); {} for any other request."""
    sp = req.spec or {}
    out = {}
    if req.mode == "exec":
        ex = _exec_options(broker, req)
        if ex is not None:
            out["exec_host"] = ex
    elif req.mode == "session":
        out["session_limits"] = {"ttl_s": {"min": min(sessions_mod.TTL_FLOOR, sp["ttl_s"]), "max": sp["ttl_s"]},
                                 "max_calls": {"min": 1, "max": sp["max_calls"]}}
    elif req.mode == "plan":
        out["plan_durations"] = [{"seconds": s, "label": plans_mod._hm(s)}
                                 for s in plans_mod.duration_choices(sp["requested_s"])]
    elif req.mode in ("guidance", "rules"):
        ents = sp.get("entries") or []
        out["entries"] = [{"index": i, "label": _entry_label({"kind": "guidance", **e} if req.mode == "guidance"
                                                             else e)}
                          for i, e in enumerate(ents)]
        # the review's `confirm` names every entry; when the approver picks some, the app asks this one instead
        out["apply_confirm"] = (
            "Apply only the entries you picked? They change what agents may do without asking you."
            if req.mode == "rules" else "Change the risk guidance of only the credentials you picked? Guidance can "
            "lower ratings.")
        if req.mode == "rules":
            out["rules_expiry"] = [{"value": "", "label": "As proposed"}] + [
                {"value": c, "label": f"At most {c} days"} for c in rulesprop_mod.EXPIRY_CHOICES if c != "never"]
    return out


def parse(raw):
    """Validated `choices` from a `/decide` body -> dict, or None when malformed (only shapes; decide_via checks the
    values against the request)."""
    if raw is None:
        return {}
    if not isinstance(raw, dict) or set(raw) - KEYS:
        return None
    if any(v is None for v in raw.values()):
        return None                     # a key sent is a choice made: null is none of its values
    eh, cr = raw.get("exec_host"), raw.get("confirm_replace", False)
    if eh is not None and eh not in ("once", "remember", "replace"):
        return None
    if not isinstance(cr, bool) or (cr and eh != "replace") or ("confirm_replace" in raw and eh is None):
        return None
    lim = raw.get("session_limits")
    if lim is not None:
        if not isinstance(lim, dict) or set(lim) - {"ttl_s", "max_calls"} \
                or all(v is None for v in lim.values()):
            return None
        if any(v is not None and not _int(v) for v in lim.values()):
            return None
    gs = raw.get("plan_granted_s")
    if gs is not None and not _int(gs):
        return None
    ap = raw.get("apply")
    if ap is not None and not (isinstance(ap, list) and 0 < len(ap) <= MAX_APPLY and all(_int(i) for i in ap)
                               and len(set(ap)) == len(ap)):
        return None
    ex = raw.get("rules_expiry")
    if ex is not None and not isinstance(ex, str):
        return None
    return dict(raw)


def decide_kwargs(req, choices, extra):
    """`extra` (approver_review.decide_kwargs: the page's choices at their most literal) with the app's `choices`
    applied, or None when a choice does not apply to this kind of request (a 400: nothing is claimed)."""
    if not choices:
        return extra
    out = dict(extra)
    mode = req.mode
    allowed = {"exec": {"exec_host", "confirm_replace"}, "session": {"session_limits"}, "plan": {"plan_granted_s"},
               "guidance": {"apply"}, "rules": {"apply", "rules_expiry"}}.get(mode, set())
    if set(choices) - allowed:
        return None
    if "exec_host" in choices:
        if not (req.spec or {}).get("host_state"):
            return None
        out["exec_host"] = choices["exec_host"]
        out["confirm_replace"] = choices.get("confirm_replace", False)
    if "session_limits" in choices:
        lim = choices["session_limits"]
        out["session_limits"] = {"ttl_s": lim.get("ttl_s"), "max_calls": lim.get("max_calls")}
    if "plan_granted_s" in choices:
        out["plan"] = {**(out.get("plan") or {}), "granted_s": choices["plan_granted_s"]}
    if mode == "guidance" and "apply" in choices:
        out["apply"] = list(choices["apply"])
    if mode == "rules" and ("apply" in choices or "rules_expiry" in choices):
        po = dict(out.get("proposal") or {"all": True, "expiry": ""})
        if "apply" in choices:
            po["all"] = False
            out["apply"] = list(choices["apply"])
        if "rules_expiry" in choices:
            po["expiry"] = choices["rules_expiry"]
        out["proposal"] = po
    return out
