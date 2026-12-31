"""The quick prompt: what every quick place shows for a request, decided once, here.

The quick places are the iPhone's banner and expanded card, the iPad's, the Mac and Linux approver banners, a web
push notification, a Home Assistant (Ticker) notification and a Telegram message. Each shows the four facts (prompt.facts)
and at most three buttons, in this order:

1. the main one, at most one of:
   - "Allow for N min": a timed `risk` approval (up to this request's rating, for its client only), where
     Broker.quick_grant_ok allows it as a one-tap choice (never on a root command, an unrated request or a request
     rated high);
   - "Approve": once, where an approval may be made from this place but no timed one may be the default;
   - "Open to enter value": a credential whose value is typed on the approval page (it opens that page);
   - nothing, where this place may not approve (the action policy's `approve_max_risk`, or a kind it cannot show);
2. "Deny", unless the action policy turns Deny off;
3. "More options": the app's full view of the request, or for a notification the approval page.

Two kinds of place (`place`):

- `app`: the approver apps (APNs, the Mac and Linux apps). They are signed in and show a reviewed kind's question
  (approver_review), so they offer the main button wherever `approver_api.offered_actions` (level 4) allows an
  approval; a tap answers the review shown (decided with the coordinator 2026-12-31). The main button's `action` is
  the app API's action id (`grant:risk:<minutes>`, `approve`, `enter`).
- `token`: web push, Home Assistant and Telegram, where the request's single-use token in the notification is all a
  tap needs. They never approve a kind a banner cannot show in full (`token_may_approve`); they still deny it. The
  main button's `action` is the notification action id (`grant`, `approve`, `enter`).

A remote command whose host key changed, or on a host not yet pinned, gets no main button anywhere: the host key is
compared on the full view.
"""
from . import execmode as exec_mod
from . import prompt as prompt_mod

APPROVE = "Approve"
DENY = "Deny"
MORE = "More options"
ENTER = "Open to enter value"

# kinds a token notification never approves: a banner cannot show what is approved (Notification text is a summary)
TOKEN_NEVER = ("guidance", "rules", "credential", "plan", "sudo", "ws_message")
SHOWN_MAX = 200     # a remote command longer than this is clipped in a notification's text (Broker._what)


def grant_label(minutes):
    """The timed button: "Allow for 30 min", "Allow for 1 hr"."""
    return f"Allow for {prompt_mod.fmt_minutes(minutes)}"


def exec_hidden(req):
    """A remote command a banner could not show exactly: a script (its text is the hash, not the body), or a command
    line the banner text clips or scrubs (execmode.push_text)."""
    sp = req.spec or {}
    if "script" in sp:
        return True
    text = exec_mod.display_text(sp)
    return len(text) > SHOWN_MAX or exec_mod.scrub(text) != text


def host_unsettled(req):
    """A remote command whose host key changed or is not pinned yet."""
    return req.mode == "exec" and bool((req.spec or {}).get("host_state"))


def token_may_approve(req):
    """Whether a token notification (web push, Home Assistant, Telegram) may approve `req`. Also enforced when its
    token is spent (Broker.decide_via)."""
    if req.mode in TOKEN_NEVER:
        return False
    if req.mode == "exec":
        return not (host_unsettled(req) or exec_hidden(req))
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
