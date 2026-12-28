"""OAuth 2.0 sign-in on the approval page: Authorization Code with PKCE (S256), done entirely by the broker.

An agent asks for an OAuth credential with the non-secret details only (`asb request-credential NAME --kind oauth2
--auth-url ... --token-url ... --scope ...`, request mode `credential`, `kind: "oauth2"`). Everything secret happens
in the broker's web UI, which only the human reaches:

  1. the human opens the request, checks the provider and the hosts, and types the client id and client secret;
  2. the broker makes a PKCE verifier and a state value, keeps both in memory (never on a page, in a URL it logs,
     or in the audit log), and shows a link to the provider's authorization endpoint;
  3. the provider sends the human's browser back to the broker's own callback (`APPROVE_BASE_URL/oauth2/callback`,
     the redirect URI to register with the provider). The broker checks the state (one use, ten minutes, the same
     signed-in user), exchanges the code at the token endpoint through the destination guard, and stores the client
     id, client secret, refresh token and access token as keys of one field, with the `oauth2` setting
     (oauth2refresh.py) that keeps the access token fresh from then on.

Signing in again ("Sign in again" on a credential's page in the Credentials tab) runs the same flow for an existing
oauth2 credential and replaces its tokens. Neither the client secret nor a token passes through the CLI or the
agent; the agent learns the credential's name.
"""
import base64
import hashlib
import hmac
import html
import secrets
import threading
import time
import urllib.parse

from . import oauth2refresh

FLOW_TTL_S = 600            # from "Continue to sign-in" to the provider's redirect
MAX_FLOWS = 8               # open sign-ins at once (one human)
CALLBACK_PATH = "/oauth2/callback"
ROLES = ("client_id", "client_secret", "refresh_token", "access_token")
SUFFIX = {"client_id": "_CLIENT_ID", "client_secret": "_CLIENT_SECRET", "refresh_token": "_REFRESH_TOKEN",
          "access_token": "_ACCESS_TOKEN"}
PROPOSAL_KEYS = ("auth_url", "token_url", "client_id", "client_auth", "scope", "resource", "audience")
MAX_CLIENT_ID = 512
WARNING = ("The requesting agent asked for this OAuth credential. Its purpose text is the agent's own claim and is not "
           "verified. Check that the sign-in and token addresses belong to the provider you mean, and enter the "
           "client secret only if you meant to give this service access. The agent never sees the secret or a token.")


def redirect_uri(cfg):
    """The redirect URI to register with every provider: the approval site's own callback."""
    return str(cfg.get("approve_base_url") or "").rstrip("/") + CALLBACK_PATH


def default_vars(name, prefix=None):
    """{role: VARIABLE} for a new oauth2 credential: PREFIX_CLIENT_ID, ..._CLIENT_SECRET, ..._REFRESH_TOKEN,
    ..._ACCESS_TOKEN, where PREFIX defaults to the name in capitals."""
    base = "".join(c if c.isalnum() else "_" for c in (prefix or name)).upper()
    return {role: base + SUFFIX[role] for role in ROLES}


def proposal(raw):
    """An agent's `oauth2` object -> the non-secret sign-in setup. ValueError (fixed text) on anything else, and
    for any key that could carry a secret or a token: the human enters the client secret on the approval page."""
    if not isinstance(raw, dict):
        raise ValueError("oauth2 must be an object")
    if any(k not in PROPOSAL_KEYS for k in raw):
        raise ValueError("an oauth2 request carries only " + ", ".join(PROPOSAL_KEYS)
                         + ": never a secret or a token (the human enters the client secret on the approval page)")
    out = {"auth_url": oauth2refresh.parse_auth_url(raw.get("auth_url"), "auth_url")}
    out["client_auth"] = raw.get("client_auth", "basic")
    if out["client_auth"] not in oauth2refresh.CLIENT_AUTH:
        raise ValueError("client_auth must be basic or body")
    out.update(oauth2refresh.parse_extras(raw, ""))
    cid = raw.get("client_id")
    if cid is not None and not client_id_ok(cid):
        raise ValueError("client_id must be 1 to 512 printable ASCII characters")
    token_url = raw.get("token_url")
    if oauth2refresh.plain_url(token_url, "token_url").query:     # the same checks as auth_url, before anything else
        raise ValueError("token_url must be a plain https URL (http only for a private IP address)")
    return out, token_url, cid


def client_id_ok(value):
    return (isinstance(value, str) and 0 < len(value) <= MAX_CLIENT_ID
            and oauth2refresh._TOKEN.match(value) is not None)


def secret_ok(value):
    return (isinstance(value, str) and 0 < len(value) <= 4096
            and oauth2refresh._TOKEN.match(value) is not None)


def pkce():
    """(verifier, S256 challenge), RFC 7636: 64 random bytes in base64url is 86 characters."""
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def authorize_url(auth_url, client_id, redirect, setup, state, challenge):
    """The provider's authorization URL for this sign-in, keeping any query auth_url already has."""
    params = [("response_type", "code"), ("client_id", client_id), ("redirect_uri", redirect)]
    if setup.get("scope"):
        params.append(("scope", setup["scope"]))
    params += [p for p in oauth2refresh.grant_form(setup) if p[0] != "scope"]
    params += [("state", state), ("code_challenge", challenge), ("code_challenge_method", "S256")]
    parts = urllib.parse.urlsplit(auth_url)
    # rebuilt from the parsed pairs (parse_auth_url allowed only AUTH_EXTRA_PARAMS), never copied as raw text
    query = urllib.parse.urlencode(urllib.parse.parse_qsl(parts.query, keep_blank_values=True) + params)
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, query, ""))


class Flows:
    """Sign-ins in progress, by state. Held in memory only: the verifier and the entered secret never leave the
    process, and a restart forgets every open sign-in (the human starts again)."""

    def __init__(self, clock=time.time):
        self._clock = clock
        self._lock = threading.Lock()
        self._flows = {}

    def start(self, **flow):
        """Open a sign-in. Returns (state, challenge). The oldest open sign-in goes when there are too many."""
        verifier, challenge = pkce()
        state = secrets.token_urlsafe(32)
        with self._lock:
            self._drop_expired()
            while len(self._flows) >= MAX_FLOWS:
                self._flows.pop(min(self._flows, key=lambda s: self._flows[s]["at"]))
            self._flows[state] = {**flow, "verifier": verifier, "at": self._clock()}
        return state, challenge

    def take(self, state, user):
        """The sign-in `state` belongs to, removed (one use), or None: unknown, expired or another user's. The
        comparison runs over every open state in constant time each, so a near-miss is no faster to find."""
        if not isinstance(state, str) or not state:
            return None
        with self._lock:
            self._drop_expired()
            found = None
            for s in list(self._flows):
                if hmac.compare_digest(s.encode(), state.encode()[:256]):
                    found = s
            if found is None or self._flows[found]["user"] != user:
                return None
            return self._flows.pop(found)

    def drop_for(self, target):
        """Forget every open sign-in for one request or credential (it was decided, or a sign-in finished)."""
        with self._lock:
            for s in [s for s, f in self._flows.items() if f["target"] == target]:
                self._flows.pop(s)

    def _drop_expired(self):
        now = self._clock()
        for s in [s for s, f in self._flows.items() if now - f["at"] > FLOW_TTL_S]:
            self._flows.pop(s)


# ---------------------------------------------------------------- html
def _host(url):
    return urllib.parse.urlsplit(url).hostname or ""


def setup_html(setup, token_url, hosts, callback):
    """The sign-in setup for the human: where the browser goes, where the broker sends the secret, the scopes."""
    e = html.escape
    rows = [("Sign-in page (your browser goes here)", f"<b>{e(_host(setup['auth_url']))}</b> "
             f"<code>{e(setup['auth_url'])}</code>"),
            ("Token endpoint (the broker sends the client secret here)", f"<b>{e(_host(token_url))}</b> "
             f"<code>{e(token_url)}</code>"),
            ("Client authentication", e("HTTP Basic" if setup.get("client_auth", "basic") == "basic"
                                        else "in the form body")),
            ("Scopes", " ".join(f"<code>{e(s)}</code>" for s in (setup.get("scope") or "").split()) or "none"),
            ("Allowed hosts", e(", ".join(hosts)) or "none"),
            ("Redirect URI to register with the provider", f"<code>{e(callback)}</code>")]
    res = setup.get("resource")
    if res:
        rows.insert(4, ("Resource", " ".join(f"<code>{e(r)}</code>" for r in (res if isinstance(res, list) else [res]))))
    if setup.get("audience"):
        rows.insert(4, ("Audience", f"<code>{e(setup['audience'])}</code>"))
    return "<dl class=o2>" + "".join(f"<dt>{k}</dt><dd>{v}</dd>" for k, v in rows) + "</dl>"


CSS = """
.o2 dt{font-weight:600;font-size:.85rem;margin-top:.5rem}
.o2 dd{margin:.1rem 0 0 0;word-break:break-all}
"""


def secret_fields_html(keep, cid=""):
    """The client id and secret inputs. With `keep` (signing in again) an empty box keeps the stored value."""
    from . import peek
    keep_hint = " Leave empty to keep the stored one." if keep else ""
    return ("<fieldset class=vault><legend>The OAuth client</legend>"
            "<label for=client_id>Client ID<span class=hint>From the provider's app settings." + keep_hint
            + "</span></label>"
            "<input id=client_id type=text name=client_id autocomplete=off spellcheck=false autocapitalize=off"
            + ("" if keep else " required") + f" value='{html.escape(cid)}'>"
            "<label for=client_secret>Client secret<span class=hint>Stored in the vault and used only by the broker, "
            "at the token endpoint. Leave empty for a public client (client authentication in the form body)."
            + keep_hint + "</span></label>"
            + peek.wrap("<input id=client_secret type=password name=client_secret autocomplete=new-password "
                        "spellcheck=false autocapitalize=off>") + "</fieldset>")


def errors_html(errors):
    e = html.escape
    if not errors:
        return ""
    return ("<div class=crerr role=alert><b>Nothing was stored.</b> Fix this and try again (the secret field is "
            "always cleared):<ul>" + "".join(f"<li>{e(m)}</li>" for m in errors) + "</ul></div>")


def request_form_html(req, csrf, callback, errors=(), client_id=None):
    """The entry page of an oauth2 credential request: the request, the setup, the client id and secret, and
    Continue to sign-in / Deny."""
    from . import clients as clients_mod
    from . import credreq
    e, sp = html.escape, req.spec
    what, note = credreq.describe_html(req)
    cid = client_id if client_id is not None else (sp.get("client_id") or "")
    return (
        "<h1>OAuth credential request</h1>"
        f"<div class=box>{clients_mod.from_html(req)}<br>{what}</div>"
        f"<p><small>{e(note)}</small></p>"
        f"<p><small>Expires in {max(0, int(req.expires - time.time()))}s</small></p>"
        f"{errors_html(errors)}"
        f"<div class=box>{setup_html(sp['oauth2'], sp['token_url'], sp['hosts'], callback)}</div>"
        "<form method=post action='/credential' id=f autocomplete=off class=cr>"
        f"<input type=hidden name=id value='{e(req.id)}'>"
        f"<input type=hidden name=csrf value='{e(csrf)}'>"
        + secret_fields_html(False, cid) +
        "<div class=crbtns><button class='btn approve' type=submit name=decision value=signin>"
        "Continue to sign-in</button>"
        "<button class='btn deny' type=submit name=decision value=deny formnovalidate>Deny</button></div>"
        "</form>"
        f"<p><small class=muted>Next you sign in at {e(_host(sp['oauth2']['auth_url']))}; the provider sends you back "
        "to this broker, which stores the tokens. Stored with approval on every use. Nothing is stored before the "
        "sign-in finishes.</small></p>")


def signin_form_html(name, csrf, setup, token_url, hosts, callback, errors=()):
    """`Sign in again` for an existing oauth2 credential (Credentials tab): the setup, the sign-in address and
    scopes (editable: saved to the credential's oauth2 setting when the sign-in succeeds), and the client id and
    secret (empty keeps the stored ones)."""
    e = html.escape
    return (
        f"<h1>Sign in again: {e(name)}</h1>"
        f"{errors_html(errors)}"
        f"<div class=box>{setup_html(setup, token_url, hosts, callback)}</div>"
        f"<form method=post action='/credentials/{e(name)}/signin' id=f autocomplete=off class=cr>"
        f"<input type=hidden name=csrf value='{e(csrf)}'>"
        "<label for=auth_url>Sign-in page (authorization endpoint)<span class=hint>Saved to the credential's oauth2 "
        "setting when the sign-in succeeds.</span></label>"
        f"<input id=auth_url type=text name=auth_url value='{e(setup.get('auth_url') or '')}' required "
        "spellcheck=false autocapitalize=off>"
        "<label for=scope>Scopes<span class=hint>Separated by spaces. Saved with the sign-in and sent with every "
        "refresh.</span></label>"
        f"<input id=scope type=text name=scope value='{e(setup.get('scope') or '')}' spellcheck=false "
        "autocapitalize=off>"
        + secret_fields_html(True) +
        "<div class=crbtns><button class='btn approve' type=submit name=decision value=signin>"
        "Continue to sign-in</button>"
        f"<a class='btn' href='/credentials/{e(name)}'>Cancel</a></div>"
        "</form>"
        "<p><small class=muted>The current tokens stay until the new sign-in succeeds; then the refresh and access "
        "tokens are replaced (the old field is kept as previous_value).</small></p>")


def signin_again_html(name):
    """The OAuth box on an oauth2 credential's Settings page: a link to Sign in again."""
    e = html.escape
    return ("<section class=box><h2>OAuth sign-in</h2><p>The broker refreshes this credential's access token by "
            "itself. If the refresh token stops working (the audit log shows <code>invalid_grant</code>), or to change "
            f"the scopes, sign in again.</p><p><a class='btn' href='/credentials/{e(name)}/signin'>Sign in again</a>"
            "</p></section>")


def go_html(url, host, callback):
    """The page after Continue: one link to the provider. The state and challenge in it are not secrets; the
    verifier stays in the broker."""
    e = html.escape
    return (f"<h1>Sign in at {e(host)}</h1>"
            "<p>Open the provider's sign-in page, sign in and approve the access. The provider then sends you back "
            f"to <code>{e(callback)}</code>, where the broker finishes the sign-in and stores the tokens.</p>"
            f"<p><a class='btn approve' href='{e(url)}' rel='noreferrer noopener'>Sign in at {e(host)}</a></p>"
            f"<p><small class=muted>This link works once, for {FLOW_TTL_S // 60} minutes. If the provider says the "
            "redirect URI is not allowed, add the address above to the app's callback URLs and start again.</small></p>")
