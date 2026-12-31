"""The quick prompt: what every quick place shows for a request, decided once, here.

The quick places are the iPhone's banner and expanded card, the iPad's, the Mac and Linux approver banners, a web
push notification, a Home Assistant (Ticker) notification and a Telegram message. Each shows the four facts (prompt.facts)
and at most three buttons, in this order:

1. the main one, at most one of:
   - "Allow for N min": a timed `risk` approval (up to this request's rating, for its client only), where
     Broker.quick_grant_ok allows it as a one-tap choice (never on a root command, an unrated request or one with a warning
     about which machine it is; a request rated high is treated as any other);
   - "Approve": once, where an approval may be made from this place but no timed one may be the default;
   - "Open to enter value": a credential whose value is typed on the approval page (it opens that page);
   - nothing, where this place may not approve (the action policy's `approve_max_risk`, or a kind it cannot show);
2. "Deny", unless the action policy turns Deny off;
3. "More options": the app's full view of the request, or for a notification the approval page.

Two kinds of place (`place`):

- `app`: the approver apps (APNs, the Mac and Linux apps). They are signed in, and offer the main button wherever
  `approver_api.offered_actions` (level 4) allows an approval, a kind with a review (approver_review) included,
  whatever its length: the tap answers its review. Ryan, 2026-12-31: Approve is never hidden because the details do
  not fit; the four facts (credential, machine, description, risk) are what a quick place decides on, and the full
  text is one tap away (More options). The main button's `action` is the app API's action id
  (`grant:risk:<minutes>`, `approve`, `enter`).
- `token`: web push, Home Assistant and Telegram, where the request's single-use token in the notification is all a
  tap needs. They never approve the kinds in TOKEN_NEVER, nor a remote command with a script or a host key to compare
  or a command line over SHOWN_MAX characters (`token_may_approve`); they still deny them. The main button's
  `action` is the notification action id (`grant`, `approve`, `enter`).

A request with a warning about which machine it is (`identity_warning`: a host key changed or not yet pinned, a
machine or server name that disagrees, a TLS pin change) gets no main button anywhere: the warning is read on the
full view.
"""
from . import execmode as exec_mod
from . import prompt as prompt_mod

APPROVE = "Approve"
DENY = "Deny"
MORE = "More options"
ENTER = "Open to enter value"

# kinds a token notification never approves: a banner cannot show what is approved (Notification text is a summary)
TOKEN_NEVER = ("guidance", "rules", "credential", "plan", "sudo", "ws_message")
SHOWN_MAX = 60      # the longest remote command line a token notification may approve (prompt.code_line's clip)


def grant_label(minutes):
    """The timed button: "Allow for 30 min", "Allow for 1 hr"."""
    return f"Allow for {prompt_mod.fmt_minutes(minutes)}"


def exec_hidden(req):
    """A remote command an older app's `target` line could not show exactly: a script (its text is the hash, not the
    body), or a command line it clips (200 characters) or scrubs (execmode.push_text)."""
    sp = req.spec or {}
    if "script" in sp:
        return True
    text = exec_mod.display_text(sp)
    return len(text) > 200 or exec_mod.scrub(text) != text


def shown_whole(req):
    """A remote command short and plain enough for a token notification to approve: no script, no host key to compare,
    no machine-name warning, a command line of at most SHOWN_MAX characters (prompt.code_line's clip), nothing in it
    scrubbed as a secret. A cap, not a promise of what is displayed: the prompt may show the model's description
    instead (the four facts are what a quick place decides on). False for every other kind (a root command is in
    TOKEN_NEVER)."""
    sp = req.spec or {}
    if req.mode != "exec" or "script" in sp or host_unsettled(req) or sp.get("machine_mismatch"):
        return False
    text = exec_mod.display_text(sp)
    return len(text) <= SHOWN_MAX and exec_mod.scrub(text) == text


def host_unsettled(req):
    """A remote command whose host key changed or is not pinned yet."""
    return req.mode == "exec" and bool((req.spec or {}).get("host_state"))


def identity_warning(broker, req):
    """The request carries a warning about which machine it is: a remote command whose host key changed or is not
    pinned, or whose machine name disagrees with its address; an SSH login whose machine name disagrees, whose session
    bind is invalid or for an earlier hop, or whose server name disagrees with a pinned host key or the server
    directory; a change to a credential's TLS pin (a server's certificate changed: its old and new fingerprints are
compared, as a changed host key is). (A login whose server is merely unverified, with no warning, is not one.) No quick
place approves it: the warning is read on the full view."""
    if host_unsettled(req) or (req.mode == "exec" and (req.spec or {}).get("machine_mismatch")):
        return True
    if req.mode == "store" and (req.spec or {}).get("tls_change") is not None:
        return True     # a server's certificate changed: the old and new pins are compared on the full view
    if req.mode == "ssh_sign":
        host = (req.spec or {}).get("host") or {}
        if host.get("machine_mismatch") or host.get("bind_invalid") or host.get("chain_mismatch"):
            return True     # a machine name that disagrees, an invalid session bind, a bind for an earlier hop
        naming = broker.server_naming(req)
        return bool(naming and (naming.get("pinned_mismatch") or naming.get("mismatch")))
    return False


def token_may_approve(req):
    """Whether a token notification (web push, Home Assistant, Telegram) may approve `req`. Also enforced when its
    token is spent (Broker.decide_via)."""
    if req.mode in TOKEN_NEVER:
        return False
    if req.mode == "exec":
        return shown_whole(req)
    return True


def needs_value(req):
    """A credential request whose value the human types on the approval page."""
    return req.mode == "credential" and not (req.spec or {}).get("ws_change")


def view(*, may_approve, deny, entry=False, grant_minutes=None, place="app"):
    """The quick prompt as data: {"primary": {"action", "label"} | None, "deny": "Deny" | None, "more": label}.

    `may_approve`: an approval may be made from this place (its policy and kind allow it); `deny`: the policy allows
    Deny; `entry`: the value is typed on the approval page; `grant_minutes`: the "Allow for" minutes where a quick
    timed approval is allowed, else None."""
    primary = None
    if entry:
        primary = {"action": "enter", "label": ENTER}
    elif may_approve and grant_minutes:
        primary = {"action": f"grant:risk:{grant_minutes}" if place == "app" else "grant",
                   "label": grant_label(grant_minutes)}
    elif may_approve:
        primary = {"action": "approve", "label": APPROVE}
    return {"primary": primary, "deny": DENY if deny else None, "more": MORE}
